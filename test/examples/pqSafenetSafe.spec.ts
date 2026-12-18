import { anyValue } from '@nomicfoundation/hardhat-chai-matchers/withArgs'
import { loadFixture } from '@nomicfoundation/hardhat-network-helpers'
import { expect } from 'chai'
import { ZeroAddress } from 'ethers'
import { ethers } from 'hardhat'

import {
  buildMultiSendSafeTx,
  buildSafeTransaction,
  createConfiguration,
  createSafe,
  enableGuard,
  encodeAllOfConfig,
  encodeAllOfContext,
  encodeCoSignerConfig,
  execTransaction,
  randomAddress,
  SafeOperation,
  TransactionParametersWithNonce
} from '../../src/utils'
import { ILeanSphincsSigner__factory, TestFROST, TestModule } from '../../typechain-types'
import {
  deployAllOfPolicy,
  deployCoSignerPolicy,
  deploySafe160PreContracts,
  deploySafeContracts,
  deploySafePolicyGuard,
  deploySafenetPolicy
} from '../deploy'
import {
  consensusDomainSeparator,
  encodeAttestation,
  pointFromScalar,
  signFrost,
  transactionProposalMessage
} from '../utils/frost'
import { leanSphincsKey } from '../utils/leanSphincs'

// An arbitrary Consensus deployment and Safenet group, as in the `SafenetPolicy` tests.
const CONSENSUS_CHAIN_ID = 100n
const CONSENSUS_ADDRESS = '0x1111111111111111111111111111111111111111'
const EPOCH = 7n
const GROUP_SECRET = 0x5afe5afe5afe5afe5afe5afe5afe5afe5afe5afe5afe5afe5afe5afe5afe5afen

// An example of a Safe protected by Safenet and a post-quantum (PQ) co-signer: every transaction
// needs both a Safenet attestation and a co-signature, on top of the ECDSA owners' signatures.
//
// `SafenetPolicy` verifies FROST(secp256k1) threshold signatures, and secp256k1 is no longer
// considered secure: an attacker who breaks it can forge an attestation for any transaction (see
// the README section on the security of `SafenetPolicy`). The co-signer is what keeps such an
// attacker out. Here it is a leanSPHINCS signer, an EIP-1271 contract that verifies a leanSPHINCS
// signature of the hash followed by its message suffix. A 1-of-n Safe of leanSPHINCS signers works
// too: see the PQ-ready Safe example.
//
// An `AllOfPolicy`, bound to the guard, is configured on both operation fallback keys (`CALL` and
// `DELEGATECALL`) with two children: `CoSignerPolicy` and `SafenetPolicy`. Both check the Safe
// transaction hash with the gas and refund fields zeroed, so the co-signer and Safenet sign the
// same hash. The policy context is `abi.encode(bytes[])` with one entry per child, in ascending
// address order: the co-signature and the attestation. A `multiSend` batch is a `DELEGATECALL`
// covered as a whole by the `DELEGATECALL` fallback key, with one co-signature and one attestation;
// it is not split with `MultiSendPolicy`, since Safenet attests once per nonce.
//
// Module transactions carry no context, so both children reject them. Configuration changes are
// not co-signed: see the README section on PQ co-signing.
describe('Example: Safe with Safenet and a PQ co-signer', function () {
  async function fixture() {
    const [, owner, recipient, other] = await ethers.getSigners()

    const { safeProxyFactory, safe: safeSingleton, multiSend } = await deploySafeContracts()
    const { leanSphincsSignerFactory } = await deploySafe160PreContracts()
    const { safePolicyGuard } = await deploySafePolicyGuard()
    const { allOfPolicy } = await deployAllOfPolicy({ guard: safePolicyGuard })
    const { coSignerPolicy } = await deployCoSignerPolicy()
    const { safenetPolicy } = await deploySafenetPolicy({
      consensusChainId: CONSENSUS_CHAIN_ID,
      consensusAddress: CONSENSUS_ADDRESS,
      initialEpoch: EPOCH,
      initialGroupKey: pointFromScalar(GROUP_SECRET)
    })
    const testFrost = (await (await ethers.getContractFactory('TestFROST')).deploy()) as unknown as TestFROST
    const testModule = (await (await ethers.getContractFactory('TestModule')).deploy()) as unknown as TestModule

    // The co-signer: the canonical leanSPHINCS signer of a PQ key.
    const key = await leanSphincsKey(ethers.id('PQ co-signer key'))
    const pubkey = [ethers.dataSlice(key.P, 0, 18), ethers.dataSlice(key.root, 0, 18)] as const
    await leanSphincsSignerFactory.createSigner(...pubkey)
    const cosigner = await leanSphincsSignerFactory.getSigner(...pubkey)
    const suffix = await ILeanSphincsSigner__factory.connect(cosigner, ethers.provider).MESSAGE_SUFFIX()

    const safe = await createSafe({
      owners: [owner],
      saltNonce: 0x5afe9an,
      safeProxyFactory,
      singleton: safeSingleton
    })
    await owner.sendTransaction({ to: await safe.getAddress(), value: ethers.parseEther('10') })

    // Both children on both operation fallback keys. `SafenetPolicy` takes no configuration.
    const allOfConfig = encodeAllOfConfig([
      { policy: await coSignerPolicy.getAddress(), data: encodeCoSignerConfig(cosigner) },
      { policy: await safenetPolicy.getAddress() }
    ])
    await enableGuard({
      owners: [owner],
      safe,
      safePolicyGuard,
      configurations: [SafeOperation.Call, SafeOperation.DelegateCall].map((operation) =>
        createConfiguration({ operation, policy: allOfPolicy.target as string, data: allOfConfig })
      ),
      module: await testModule.getAddress(),
      moduleGuard: true
    })

    /**
     * The hash both children check: the Safe transaction hash with the gas and refund fields zeroed.
     */
    const policyHash = (tx: TransactionParametersWithNonce) =>
      safe.getTransactionHash(tx.to!, tx.value!, tx.data!, tx.operation!, 0, 0, 0, ZeroAddress, ZeroAddress, tx.nonce)

    /**
     * A leanSPHINCS co-signature of a transaction.
     */
    const coSign = async (tx: TransactionParametersWithNonce) => {
      const signature = await key.sign(ethers.concat([await policyHash(tx), suffix]))
      expect(ethers.dataLength(signature)).to.equal(5646)
      return signature
    }

    /**
     * A Safenet attestation of a transaction, signed by the group.
     */
    const attest = async (tx: TransactionParametersWithNonce) => {
      const domainSeparator = consensusDomainSeparator(CONSENSUS_CHAIN_ID, CONSENSUS_ADDRESS)
      const oracle = randomAddress()
      const oracleDataHash = ethers.id('oracle data')
      const message = transactionProposalMessage(domainSeparator, EPOCH, oracle, oracleDataHash, await policyHash(tx))
      const { groupKey, signature } = await signFrost(testFrost, GROUP_SECRET, 0x1234abcdn, message)
      return encodeAttestation({ epoch: EPOCH, oracle, oracleDataHash, groupKey, signature })
    }

    /**
     * Executes a transaction signed by the owner, with a co-signature and an attestation (either
     * may be missing) as the policy context.
     */
    const execute = async (
      tx: TransactionParametersWithNonce,
      { coSignature, attestation }: { coSignature?: string; attestation?: string }
    ) =>
      execTransaction({
        owners: [owner],
        safe,
        to: tx.to,
        value: tx.value,
        data: tx.data,
        operation: tx.operation,
        additionalData: encodeAllOfContext([
          { policy: await coSignerPolicy.getAddress(), context: coSignature },
          { policy: await safenetPolicy.getAddress(), context: attestation }
        ])
      })

    const transfer = async (to: string, value = ethers.parseEther('1')) =>
      buildSafeTransaction({ to, value, nonce: await safe.nonce() })

    return {
      recipient,
      other,
      safe,
      safePolicyGuard,
      allOfPolicy,
      coSignerPolicy,
      safenetPolicy,
      multiSend,
      testModule,
      coSign,
      attest,
      execute,
      transfer
    }
  }

  it('executes a transaction with a co-signature and an attestation', async function () {
    const { recipient, safe, coSign, attest, execute, transfer } = await loadFixture(fixture)
    const tx = await transfer(recipient.address)
    const before = await ethers.provider.getBalance(recipient.address)

    await expect(execute(tx, { coSignature: await coSign(tx), attestation: await attest(tx) })).to.emit(
      safe,
      'ExecutionSuccess'
    )
    expect((await ethers.provider.getBalance(recipient.address)) - before).to.equal(tx.value)
  })

  it('does not execute with an attestation alone', async function () {
    const { recipient, safePolicyGuard, allOfPolicy, coSignerPolicy, attest, execute, transfer } =
      await loadFixture(fixture)
    const tx = await transfer(recipient.address)

    // A valid attestation, such as one an attacker who breaks secp256k1 could forge, is not enough.
    await expect(execute(tx, { attestation: await attest(tx) }))
      .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
      .withArgs(
        await allOfPolicy.getAddress(),
        allOfPolicy.interface.encodeErrorResult('ChildDenied', [
          await coSignerPolicy.getAddress(),
          coSignerPolicy.interface.encodeErrorResult('Unauthorized', [])
        ])
      )
  })

  it('does not execute with a co-signature alone', async function () {
    const { recipient, safePolicyGuard, allOfPolicy, safenetPolicy, coSign, execute, transfer } =
      await loadFixture(fixture)
    const tx = await transfer(recipient.address)

    await expect(execute(tx, { coSignature: await coSign(tx) }))
      .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
      .withArgs(
        await allOfPolicy.getAddress(),
        allOfPolicy.interface.encodeErrorResult('ChildDenied', [
          await safenetPolicy.getAddress(),
          safenetPolicy.interface.encodeErrorResult('MalformedAttestation', [])
        ])
      )
  })

  it('does not execute with a co-signature and an attestation of another transaction', async function () {
    const { recipient, other, safePolicyGuard, allOfPolicy, coSign, attest, execute, transfer } =
      await loadFixture(fixture)
    const tx = await transfer(recipient.address)
    const otherTx = await transfer(other.address)

    await expect(execute(tx, { coSignature: await coSign(otherTx), attestation: await attest(otherTx) }))
      .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
      .withArgs(await allOfPolicy.getAddress(), anyValue)
  })

  it('executes a multiSend batch with one co-signature and one attestation', async function () {
    const { recipient, other, safe, multiSend, coSign, attest, execute } = await loadFixture(fixture)
    const amount = ethers.parseEther('1')
    const tx = await buildMultiSendSafeTx(
      multiSend,
      [recipient, other].map(({ address }) => ({
        to: address,
        value: amount,
        data: '0x',
        operation: SafeOperation.Call
      })),
      await safe.nonce()
    )
    const before = await ethers.provider.getBalance(other.address)

    await expect(execute(tx, { coSignature: await coSign(tx), attestation: await attest(tx) })).to.emit(
      safe,
      'ExecutionSuccess'
    )
    expect((await ethers.provider.getBalance(other.address)) - before).to.equal(amount)
  })

  it('does not execute module transactions', async function () {
    const { recipient, safe, safePolicyGuard, allOfPolicy, testModule } = await loadFixture(fixture)

    // A module transaction carries no context, so it has neither a co-signature nor an attestation.
    await expect(testModule.executeTx(safe, recipient.address, ethers.parseEther('1'), '0x', SafeOperation.Call))
      .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
      .withArgs(await allOfPolicy.getAddress(), anyValue)
  })
})
