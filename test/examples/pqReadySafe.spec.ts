import { loadFixture, time } from '@nomicfoundation/hardhat-network-helpers'
import CompatibilityFallbackHandlerArtifact from '@safe-global/safe-smart-account/build/artifacts/contracts/handler/CompatibilityFallbackHandler.sol/CompatibilityFallbackHandler.json'
import SignMessageLibArtifact from '@safe-global/safe-smart-account/build/artifacts/contracts/libraries/SignMessageLib.sol/SignMessageLib.json'
import { expect } from 'chai'
import { ZeroAddress } from 'ethers'
import { ethers } from 'hardhat'

import {
  appendSignatureExtension,
  buildContractCall,
  buildMultiSendSafeTx,
  buildSafeTransaction,
  calculateSafeMessageHash,
  createConfiguration,
  createSafe,
  EIP712_SAFE_MESSAGE_TYPE,
  enableGuard,
  encodeCoSignerConfig,
  execTransaction,
  getConfigurationRoot,
  safeSignTypedData,
  SafeOperation,
  TransactionParametersWithNonce
} from '../../src/utils'
import { ILeanSphincsSigner__factory, IMinimalFallbackHandler__factory, Safe, TestModule } from '../../typechain-types'
import {
  deployAllowPolicy,
  deployCoSignerPolicy,
  deployDenyPolicy,
  deployMultiSendPolicy,
  deploySafe160PreContracts,
  deploySafeContracts,
  deploySafePolicyGuard
} from '../deploy'
import { leanSphincsKey } from '../utils/leanSphincs'

// An example of a post-quantum (PQ) ready Safe with the policy engine: the Safe keeps its ECDSA
// owners, and every transaction must also be co-signed by a co-signer Safe. This is the
// configuration that `safe-smart-account` points to as the audited alternative to its
// `CoSignerGuard` example: a `SafePolicyGuard` with a single co-signer fallback policy.
//
// The co-signer is a 1-of-n Safe whose owners are the leanSPHINCS signers of each owner of the
// Safe, so each owner also holds a PQ key for the co-signature. An attacker that can forge ECDSA
// signatures cannot execute transactions without one of the PQ keys.
//
// `CoSignerPolicy` is configured on both operation fallback keys (`CALL` and `DELEGATECALL`) and
// nothing else, so it covers every transaction, and a `multiSend` batch is co-signed as a whole.
// The policy checks the Safe transaction hash with the gas and refund fields zeroed, so that is the
// hash the co-signer signs, whatever gas fields the owners use. The co-signer Safe validates it
// with its `CompatibilityFallbackHandler`: its owners sign the `SafeMessage` of that hash.
//
// The Safe uses the `MinimalFallbackHandler`, so it doesn't accept off-chain owner signatures for
// EIP-1271 messages: messages are signed with `SignMessageLib` in a Safe transaction, which needs
// the PQ co-signature like any other. Module transactions carry no co-signature, so the policy
// rejects them.
//
// Configuration changes are NOT co-signed: the guard lets the owners request and apply them, after
// its `DELAY`. An attacker that can forge the ECDSA owners can therefore change the configuration
// once the delay has passed. The delay is the time to respond, with a co-signed transaction: see
// the README section on PQ co-signing and configuration changes.
//
// The leanSPHINCS signer, its factory and the `MinimalFallbackHandler` are from Safe v1.6.0, which
// is neither released nor audited: they are deployed from `test/deploy/safe-1.6.0-pre/`. The Safes
// themselves are v1.5.0.
describe('Example: PQ-ready Safe', function () {
  // The Safe methods that change its owners or threshold.
  const OWNER_MANAGEMENT = ['addOwnerWithThreshold', 'removeOwner', 'swapOwner', 'changeThreshold'] as const

  /**
   * Sets up the example. With `denyOwnerManagement`, the Safe also denies changing its owners and
   * threshold, even with a co-signature: a setup with no co-signed way to rotate the owners. A
   * `DELEGATECALL` can run any code as the Safe, owner changes included, so that setup also denies
   * the `DELEGATECALL` fallback key, and checks each sub-transaction of a `multiSend` batch with
   * `MultiSendPolicy` instead.
   */
  async function setup({ denyOwnerManagement }: { denyOwnerManagement: boolean }) {
    const [, user1, user2, recipient, relayer] = await ethers.getSigners()
    const { chainId } = await ethers.provider.getNetwork()

    const {
      safeProxyFactory,
      safe: safeSingleton,
      multiSend,
      compatibilityFallbackHandler
    } = await deploySafeContracts()
    const { leanSphincsSignerFactory, minimalFallbackHandler } = await deploySafe160PreContracts()
    const {
      safePolicyGuard,
      options: { delay }
    } = await deploySafePolicyGuard()
    const { coSignerPolicy } = await deployCoSignerPolicy()
    const { allowPolicy } = await deployAllowPolicy()
    const { denyPolicy } = await deployDenyPolicy()
    const { multiSendPolicy } = await deployMultiSendPolicy()
    const signMessageLib = await (
      await ethers.getContractFactory(SignMessageLibArtifact.abi, SignMessageLibArtifact.bytecode)
    ).deploy()
    const testModule = (await (await ethers.getContractFactory('TestModule')).deploy()) as unknown as TestModule

    // Each leanSPHINCS public key has a canonical signer, created by the signer factory. A
    // leanSPHINCS owner signs the hash followed by the signer's message suffix.
    const pqOwner = async (seed: string) => {
      const key = await leanSphincsKey(ethers.id(seed))
      const pubkey = [ethers.dataSlice(key.P, 0, 18), ethers.dataSlice(key.root, 0, 18)] as const
      await leanSphincsSignerFactory.createSigner(...pubkey)
      const address = await leanSphincsSignerFactory.getSigner(...pubkey)
      const suffix = await ILeanSphincsSigner__factory.connect(address, ethers.provider).MESSAGE_SUFFIX()
      return {
        address,
        sign: async (hash: string) => key.sign(ethers.concat([hash, suffix]))
      }
    }
    // The PQ keys of `user1` and `user2`.
    const pq1 = await pqOwner('PQ key of user 1')
    const pq2 = await pqOwner('PQ key of user 2')

    // The Safe: ECDSA owners, threshold 1, and the `MinimalFallbackHandler`.
    const safe = await createSafe({
      owners: [user1, user2],
      threshold: 1,
      fallbackHandler: await minimalFallbackHandler.getAddress(),
      saltNonce: 0x9a1n,
      safeProxyFactory,
      singleton: safeSingleton
    })
    const safeAddress = await safe.getAddress()
    await user1.sendTransaction({ to: safeAddress, value: ethers.parseEther('10') })

    // The co-signer Safe: the PQ signers of both owners, threshold 1.
    const initializer = safeSingleton.interface.encodeFunctionData('setup', [
      [pq1.address, pq2.address],
      1,
      ZeroAddress,
      '0x',
      await compatibilityFallbackHandler.getAddress(),
      ZeroAddress,
      0,
      ZeroAddress
    ])
    const cosignerAddress = await safeProxyFactory.createProxyWithNonce.staticCall(safeSingleton, initializer, 0x9a2n)
    await safeProxyFactory.createProxyWithNonce(safeSingleton, initializer, 0x9a2n)
    const cosignerHandler = new ethers.Contract(
      cosignerAddress,
      CompatibilityFallbackHandlerArtifact.abi,
      ethers.provider
    )

    // `CoSignerPolicy` with the co-signer Safe on both operation fallback keys, and nothing else.
    // It is applied with `configureImmediately` before the guards are installed. The test module
    // is enabled only to show that module transactions are rejected.
    const coSignerConfig = encodeCoSignerConfig(cosignerAddress)
    await enableGuard({
      owners: [user1],
      safe,
      safePolicyGuard,
      configurations: [
        createConfiguration({
          policy: await coSignerPolicy.getAddress(),
          data: coSignerConfig
        }),
        ...(denyOwnerManagement
          ? [
              createConfiguration({
                operation: SafeOperation.DelegateCall,
                policy: await denyPolicy.getAddress()
              }),
              createConfiguration({
                target: await multiSend.getAddress(),
                selector: multiSend.interface.getFunction('multiSend')!.selector,
                operation: SafeOperation.DelegateCall,
                policy: await multiSendPolicy.getAddress()
              }),
              ...OWNER_MANAGEMENT.map((method) =>
                createConfiguration({
                  target: safeAddress,
                  selector: safe.interface.getFunction(method).selector,
                  policy: denyPolicy.target as string
                })
              )
            ]
          : [
              createConfiguration({
                operation: SafeOperation.DelegateCall,
                policy: await coSignerPolicy.getAddress(),
                data: coSignerConfig
              })
            ])
      ],
      module: await testModule.getAddress(),
      moduleGuard: true
    })

    type PQOwner = typeof pq1

    /**
     * The hash `CoSignerPolicy` checks for a transaction of the Safe: its Safe transaction hash with
     * the gas and refund fields zeroed, at the transaction's nonce.
     */
    const coSignedHash = (tx: TransactionParametersWithNonce) =>
      safe.getTransactionHash(tx.to!, tx.value!, tx.data!, tx.operation!, 0, 0, 0, ZeroAddress, ZeroAddress, tx.nonce)

    /**
     * Co-signs a hash with a PQ owner of the co-signer Safe: the owner signs the co-signer Safe's
     * `SafeMessage` of the hash, as a Safe contract signature.
     */
    const coSignHash = async (pq: PQOwner, hash: string) => {
      const message = ethers.AbiCoder.defaultAbiCoder().encode(['bytes32'], [hash])
      const messageHash = await calculateSafeMessageHash(cosignerAddress, message, Number(chainId))
      // The co-signer Safe validates the same message hash.
      expect(await cosignerHandler.getMessageHashForSafe(cosignerAddress, message)).to.equal(messageHash)
      const signature = await pq.sign(messageHash)
      expect(ethers.dataLength(signature)).to.equal(5646)
      return contractSignature(pq.address, signature)
    }

    /**
     * Co-signs a transaction of the Safe with a PQ owner of the co-signer Safe.
     */
    const coSign = async (pq: PQOwner, tx: TransactionParametersWithNonce) => coSignHash(pq, await coSignedHash(tx))

    /**
     * Executes a transaction of the Safe, signed by an ECDSA owner (the executor, as an approved
     * hash; `user1` by default), with an optional co-signature as the policy context.
     */
    const execute = (tx: TransactionParametersWithNonce, coSignature?: string, owner = user1) =>
      execTransaction({
        owners: [owner],
        safe,
        to: tx.to,
        value: tx.value,
        data: tx.data,
        operation: tx.operation,
        baseGas: tx.baseGas,
        gasToken: tx.gasToken,
        refundReceiver: tx.refundReceiver,
        additionalData: coSignature
      })

    /**
     * Executes a transaction of the Safe signed by a PQ owner, once the owners are rotated to the
     * leanSPHINCS signers. The owner signs the Safe transaction hash; `relayer` submits it.
     */
    const executeAsPQOwner = async (pq: PQOwner, tx: TransactionParametersWithNonce, coSignature?: string) => {
      const safeTxHash = await safe.getTransactionHash(
        tx.to!,
        tx.value!,
        tx.data!,
        tx.operation!,
        0,
        0,
        0,
        ZeroAddress,
        ZeroAddress,
        tx.nonce
      )
      const ownerSignature = contractSignature(pq.address, await pq.sign(safeTxHash))
      const signatures = coSignature ? appendSignatureExtension(ownerSignature, coSignature) : ownerSignature
      return safe
        .connect(relayer)
        .execTransaction(tx.to!, tx.value!, tx.data!, tx.operation!, 0, 0, 0, ZeroAddress, ZeroAddress, signatures)
    }

    return {
      user1,
      user2,
      recipient,
      safe,
      safeAddress,
      safePolicyGuard,
      coSignerPolicy,
      allowPolicy,
      denyPolicy,
      multiSend,
      multiSendPolicy,
      signMessageLib,
      testModule,
      delay,
      pq1,
      pq2,
      coSignedHash,
      coSignHash,
      coSign,
      execute,
      executeAsPQOwner
    }
  }

  const fixture = () => setup({ denyOwnerManagement: false })
  const fixtureWithoutOwnerRotation = () => setup({ denyOwnerManagement: true })

  const transfer = async (safe: Safe, to: string, value = ethers.parseEther('1')) =>
    buildSafeTransaction({ to, value, data: '0x', nonce: await safe.nonce() })

  describe('transactions', function () {
    it('execute when co-signed with the PQ key of the executing owner', async function () {
      const { recipient, safe, pq1, coSign, execute } = await loadFixture(fixture)
      const tx = await transfer(safe, recipient.address)
      const before = await ethers.provider.getBalance(recipient.address)
      await expect(execute(tx, await coSign(pq1, tx))).to.emit(safe, 'ExecutionSuccess')
      expect((await ethers.provider.getBalance(recipient.address)) - before).to.equal(tx.value)
    })

    it('execute when co-signed with the PQ key of another owner', async function () {
      const { recipient, safe, pq2, coSign, execute } = await loadFixture(fixture)
      const tx = await transfer(safe, recipient.address)
      await expect(execute(tx, await coSign(pq2, tx))).to.emit(safe, 'ExecutionSuccess')
    })

    it('do not execute without a co-signature', async function () {
      const { recipient, safe, safePolicyGuard, coSignerPolicy, execute } = await loadFixture(fixture)
      const tx = await transfer(safe, recipient.address)
      await expect(execute(tx))
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(await coSignerPolicy.getAddress(), coSignerPolicy.interface.encodeErrorResult('Unauthorized', []))
    })

    it('do not execute when co-signed with an ECDSA key', async function () {
      const { user1, recipient, safe, safeAddress, safePolicyGuard, coSignerPolicy, execute } =
        await loadFixture(fixture)
      const tx = await transfer(safe, recipient.address)
      // A valid 65-byte ECDSA signature of the hash `CoSignerPolicy` checks.
      const { data: ecdsaSignature } = await safeSignTypedData(user1, safeAddress, tx)
      await expect(execute(tx, ecdsaSignature))
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(await coSignerPolicy.getAddress(), coSignerPolicy.interface.encodeErrorResult('Unauthorized', []))
    })

    it('do not execute when co-signed for another transaction', async function () {
      const { user2, recipient, safe, safePolicyGuard, coSignerPolicy, pq1, coSign, execute } =
        await loadFixture(fixture)
      const tx = await transfer(safe, recipient.address)
      const other = await transfer(safe, user2.address)
      await expect(execute(tx, await coSign(pq1, other)))
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(await coSignerPolicy.getAddress(), coSignerPolicy.interface.encodeErrorResult('Unauthorized', []))
    })

    it('do not accept a co-signature again', async function () {
      const { recipient, safe, safeAddress, safePolicyGuard, coSignerPolicy, pq1, coSignedHash, coSign, execute } =
        await loadFixture(fixture)
      const tx = await transfer(safe, recipient.address)
      const coSignature = await coSign(pq1, tx)
      await execute(tx, coSignature)
      expect(await coSignerPolicy.isCoSignatureSpent(safePolicyGuard, safeAddress, await coSignedHash(tx))).to.equal(
        true
      )

      // The co-signature is spent, and the hash pins the nonce, so it doesn't authorize the same
      // transaction at the next nonce either. (`CoSignatureAlreadySpent` itself is only reachable
      // within one Safe transaction, by repeating a sub-transaction under `MultiSendPolicy`.)
      await expect(execute({ ...tx, nonce: await safe.nonce() }, coSignature))
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(await coSignerPolicy.getAddress(), coSignerPolicy.interface.encodeErrorResult('Unauthorized', []))
    })

    it('execute a multiSend batch with a single co-signature', async function () {
      const { user2, recipient, safe, multiSend, pq1, coSign, execute } = await loadFixture(fixture)
      const amount = ethers.parseEther('1')
      const nonce = await safe.nonce()
      const tx = await buildMultiSendSafeTx(
        multiSend,
        [
          { to: recipient.address, value: amount, data: '0x', operation: SafeOperation.Call },
          { to: user2.address, value: amount, data: '0x', operation: SafeOperation.Call }
        ],
        nonce
      )
      const before = await ethers.provider.getBalance(recipient.address)
      // The batch is a `DELEGATECALL` to `multiSend`, covered as a whole by the `DELEGATECALL`
      // fallback key.
      await expect(execute(tx, await coSign(pq1, tx))).to.emit(safe, 'ExecutionSuccess')
      expect((await ethers.provider.getBalance(recipient.address)) - before).to.equal(amount)
    })

    it('need the co-signature over the zeroed gas fields', async function () {
      const {
        user1,
        recipient,
        safe,
        safePolicyGuard,
        coSignerPolicy,
        pq1,
        coSignedHash,
        coSignHash,
        coSign,
        execute
      } = await loadFixture(fixture)
      // The owners sign a transaction with a non-zero `baseGas` and `refundReceiver` (the guard
      // allows them, since `gasPrice` must be zero), so their Safe transaction hash differs from
      // the one the policy checks.
      const tx = { ...(await transfer(safe, recipient.address)), baseGas: 1, refundReceiver: user1.address }
      const ownersHash = await safe.getTransactionHash(
        tx.to!,
        tx.value!,
        tx.data!,
        tx.operation!,
        tx.safeTxGas!,
        tx.baseGas,
        tx.gasPrice!,
        tx.gasToken!,
        tx.refundReceiver,
        tx.nonce
      )
      expect(ownersHash).to.not.equal(await coSignedHash(tx))

      // A co-signature over the owners' hash is rejected, and one over the zeroed hash is accepted.
      await expect(execute(tx, await coSignHash(pq1, ownersHash)))
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(await coSignerPolicy.getAddress(), coSignerPolicy.interface.encodeErrorResult('Unauthorized', []))
      await expect(execute(tx, await coSign(pq1, tx))).to.emit(safe, 'ExecutionSuccess')
    })
  })

  describe('guard removal', function () {
    for (const [method, event] of [
      ['setGuard', 'ChangedGuard'],
      ['setModuleGuard', 'ChangedModuleGuard']
    ] as const) {
      it(`needs a co-signature to ${method}(address(0))`, async function () {
        const { safe, safePolicyGuard, coSignerPolicy, pq1, coSign, execute } = await loadFixture(fixture)
        const tx = await buildContractCall(safe, method, [ZeroAddress], await safe.nonce())
        await expect(execute(tx))
          .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
          .withArgs(await coSignerPolicy.getAddress(), coSignerPolicy.interface.encodeErrorResult('Unauthorized', []))
        await expect(execute(tx, await coSign(pq1, tx)))
          .to.emit(safe, event)
          .withArgs(ZeroAddress)
      })
    }
  })

  // KNOWN LIMITATION. Configuration changes are authorized by the ECDSA owners alone, behind the
  // guard's `DELAY`: the guard exempts `requestConfiguration`, `applyConfiguration` and
  // `invalidateRoot` from policies, so no co-signature is involved. An attacker who computes the
  // private keys of a threshold of owners (here the threshold is 1, so `user2`'s key suffices) can
  // therefore get around the co-signer once the delay has passed. The delay is time to respond,
  // not a defence on its own: during it, the owners must use co-signed transactions to rotate every
  // owner to a PQ signer, or move the funds to a fresh Safe. A setup with no co-signed way to
  // rotate the owners ends in a stalemate. See the README section on PQ co-signing and
  // configuration changes.
  describe('known limitation: a threshold of compromised ECDSA owners', function () {
    /**
     * A configuration that drops the co-signer from the `CALL` fallback key.
     */
    const maliciousConfiguration = async (allowPolicy: { getAddress(): Promise<string> }) => [
      createConfiguration({ operation: SafeOperation.Call, policy: await allowPolicy.getAddress() })
    ]

    it('can get around the co-signer once the delay has passed', async function () {
      const { user2, recipient, safe, safePolicyGuard, allowPolicy, delay, execute } = await loadFixture(fixture)
      const configurations = await maliciousConfiguration(allowPolicy)
      const root = getConfigurationRoot(configurations)

      // The attacker requests the configuration with `user2`'s key alone, without a co-signature.
      const request = await buildContractCall(safePolicyGuard, 'requestConfiguration', [root], await safe.nonce())
      await expect(execute(request, undefined, user2)).to.emit(safe, 'ExecutionSuccess')

      // It can't be applied before the delay...
      const apply = async () =>
        buildContractCall(safePolicyGuard, 'applyConfiguration', [configurations], await safe.nonce())
      await expect(execute(await apply(), undefined, user2)).to.be.revertedWithCustomError(
        safePolicyGuard,
        'RootConfigurationPending'
      )

      // ...but after it, the attacker applies it, and moves funds without a co-signature.
      await time.increase(delay)
      await expect(execute(await apply(), undefined, user2)).to.emit(safe, 'ExecutionSuccess')
      await expect(execute(await transfer(safe, recipient.address), undefined, user2)).to.emit(safe, 'ExecutionSuccess')
    })

    it('cannot be stopped with invalidateRoot alone', async function () {
      const { user2, safe, safeAddress, safePolicyGuard, allowPolicy, execute } = await loadFixture(fixture)
      const root = getConfigurationRoot(await maliciousConfiguration(allowPolicy))
      const call = async (method: string) => buildContractCall(safePolicyGuard, method, [root], await safe.nonce())

      // The owners invalidate every request, and the attacker requests it again straight away.
      // Neither needs a co-signature, so this can go on for ever.
      for (let i = 0; i < 3; i++) {
        await execute(await call('requestConfiguration'), undefined, user2)
        expect(await safePolicyGuard.rootConfigured(safeAddress, root)).to.not.equal(0n)
        await execute(await call('invalidateRoot'))
        expect(await safePolicyGuard.rootConfigured(safeAddress, root)).to.equal(0n)
      }
    })

    it('are locked out once the owners are rotated to PQ signers with a co-signed transaction', async function () {
      const {
        user1,
        user2,
        safe,
        safeAddress,
        safePolicyGuard,
        allowPolicy,
        multiSend,
        pq1,
        pq2,
        coSign,
        execute,
        executeAsPQOwner
      } = await loadFixture(fixture)
      const root = getConfigurationRoot(await maliciousConfiguration(allowPolicy))
      await execute(
        await buildContractCall(safePolicyGuard, 'requestConfiguration', [root], await safe.nonce()),
        undefined,
        user2
      )

      // During the delay, the owners rotate every owner to its PQ signer, in one co-signed batch.
      const SENTINEL = '0x0000000000000000000000000000000000000001'
      const rotation = await buildMultiSendSafeTx(
        multiSend,
        [
          {
            to: safeAddress,
            data: safe.interface.encodeFunctionData('swapOwner', [SENTINEL, user1.address, pq1.address])
          },
          {
            to: safeAddress,
            data: safe.interface.encodeFunctionData('swapOwner', [pq1.address, user2.address, pq2.address])
          }
        ].map((tx) => ({ ...tx, value: 0n, operation: SafeOperation.Call })),
        await safe.nonce()
      )
      await expect(execute(rotation, await coSign(pq1, rotation))).to.emit(safe, 'ExecutionSuccess')
      expect(await safe.getOwners()).to.deep.equal([pq1.address, pq2.address])

      // The attacker's ECDSA key no longer authorizes anything, not even a request: `GS026` is Safe's
      // "not an owner" error.
      await expect(
        execute(
          await buildContractCall(safePolicyGuard, 'requestConfiguration', [root], await safe.nonce()),
          undefined,
          user2
        )
      ).to.be.revertedWith('GS026')

      // The PQ owners invalidate the malicious root once and for all.
      await expect(
        executeAsPQOwner(pq1, await buildContractCall(safePolicyGuard, 'invalidateRoot', [root], await safe.nonce()))
      ).to.emit(safe, 'ExecutionSuccess')
      expect(await safePolicyGuard.rootConfigured(safeAddress, root)).to.equal(0n)
    })

    it('leave the Safe in a stalemate when no co-signed policy can rotate the owners', async function () {
      const {
        user1,
        user2,
        recipient,
        safe,
        safeAddress,
        safePolicyGuard,
        denyPolicy,
        allowPolicy,
        multiSend,
        multiSendPolicy,
        pq1,
        coSign,
        execute
      } = await loadFixture(fixtureWithoutOwnerRotation)
      const root = getConfigurationRoot(await maliciousConfiguration(allowPolicy))
      await execute(
        await buildContractCall(safePolicyGuard, 'requestConfiguration', [root], await safe.nonce()),
        undefined,
        user2
      )

      // The owners can't rotate the attacker out, even with a co-signature.
      const swap = await buildContractCall(
        safe,
        'swapOwner',
        ['0x0000000000000000000000000000000000000001', user1.address, recipient.address],
        await safe.nonce()
      )
      await expect(execute(swap, await coSign(pq1, swap)))
        .to.be.revertedWithCustomError(safePolicyGuard, 'AccessDenied')
        .withArgs(await denyPolicy.getAddress())

      // Nor in a co-signed `multiSend` batch: each of its sub-transactions is checked against its own
      // key, so the swap reaches the deny entry.
      const batch = await buildMultiSendSafeTx(multiSend, [swap], await safe.nonce())
      const swapCoSignature = await coSign(pq1, swap)
      await expect(
        execute(
          batch,
          ethers.solidityPacked(['uint256', 'bytes'], [ethers.dataLength(swapCoSignature), swapCoSignature])
        )
      )
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(
          await multiSendPolicy.getAddress(),
          safePolicyGuard.interface.encodeErrorResult('AccessDenied', [await denyPolicy.getAddress()])
        )

      // So the owners and the attacker can only keep invalidating and requesting the root (see
      // above) for as long as the Safe exists. The only way out is to move the funds to a fresh
      // Safe, with co-signed transfers.
      const funds = await ethers.provider.getBalance(safeAddress)
      const exit = await transfer(safe, recipient.address, funds)
      await expect(execute(exit, await coSign(pq1, exit))).to.emit(safe, 'ExecutionSuccess')
      expect(await ethers.provider.getBalance(safeAddress)).to.equal(0n)
    })
  })

  describe('modules', function () {
    it('cannot execute transactions', async function () {
      const { recipient, safeAddress, safePolicyGuard, coSignerPolicy, testModule } = await loadFixture(fixture)
      // A module transaction carries no context, so it can't be co-signed.
      await expect(
        testModule.executeTx(safeAddress, recipient.address, ethers.parseEther('1'), '0x', SafeOperation.Call)
      )
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(
          await coSignerPolicy.getAddress(),
          coSignerPolicy.interface.encodeErrorResult('ModulePathUnsupported', [])
        )
    })
  })

  describe('messages', function () {
    it('are not signed off-chain by the owners', async function () {
      const { user1, safe, safeAddress } = await loadFixture(fixture)
      const validator = IMinimalFallbackHandler__factory.connect(safeAddress, ethers.provider)
      const hash = ethers.id('a message')
      // A valid owner signature of the Safe's `SafeMessage`, as the `CompatibilityFallbackHandler`
      // would accept it.
      const { chainId } = await ethers.provider.getNetwork()
      const signature = await user1.signTypedData(
        { verifyingContract: safeAddress, chainId },
        EIP712_SAFE_MESSAGE_TYPE,
        {
          message: ethers.AbiCoder.defaultAbiCoder().encode(['bytes32'], [hash])
        }
      )
      expect(await safe.isOwner(user1.address)).to.equal(true)
      await expect(validator.isValidSignature(hash, signature)).to.be.revertedWith('Signature not supported')
    })

    it('are signed with a co-signed SignMessageLib transaction', async function () {
      const { safe, safeAddress, safePolicyGuard, coSignerPolicy, signMessageLib, pq1, coSign, execute } =
        await loadFixture(fixture)
      const validator = IMinimalFallbackHandler__factory.connect(safeAddress, ethers.provider)
      const hash = ethers.id('a message')
      await expect(validator.isValidSignature(hash, '0x')).to.be.revertedWith('Hash not approved')

      // `signMessage` takes the message `abi.encode(hash)`, which is `hash` itself.
      const tx = await buildContractCall(signMessageLib, 'signMessage', [hash], await safe.nonce(), true)
      await expect(execute(tx))
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(await coSignerPolicy.getAddress(), coSignerPolicy.interface.encodeErrorResult('Unauthorized', []))
      await expect(execute(tx, await coSign(pq1, tx))).to.emit(safe, 'ExecutionSuccess')

      expect(await validator.isValidSignature(hash, '0x')).to.equal('0x1626ba7e')
    })
  })
})

/**
 * Encodes a Safe contract signature (`v = 0`) of a single owner: the owner's address, the offset of
 * the signature data, then its length and the data.
 */
function contractSignature(owner: string, signature: string): string {
  return ethers.solidityPacked(
    ['uint256', 'uint256', 'uint8', 'uint256', 'bytes'],
    [owner, 65, 0, ethers.dataLength(signature), signature]
  )
}
