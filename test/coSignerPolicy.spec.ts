import { loadFixture } from '@nomicfoundation/hardhat-network-helpers'
import SignMessageLibArtifact from '@safe-global/safe-smart-account/build/artifacts/contracts/libraries/SignMessageLib.sol/SignMessageLib.json'
import { expect } from 'chai'
import { ZeroAddress } from 'ethers'
import { ethers } from 'hardhat'

import {
  buildMultiSendSafeTx,
  buildSafeTransaction,
  calculateSafeMessageHash,
  createConfiguration,
  createSafe,
  enableGuard,
  encodeCoSignerConfig,
  execTransaction,
  randomAddress,
  safeSignTypedData,
  SafeOperation,
  TransactionParametersWithNonce
} from '../src/utils'
import { TestModule } from '../typechain-types'
import {
  deploySafeContracts,
  deploySafePolicyGuard,
  deployAllowPolicy,
  deployCoSignerPolicy,
  deployMultiSendPolicy,
  deployTestERC1271Signer
} from './deploy'

// A leanSPHINCS signer's EIP-1271 signature is 5646 bytes.
const LEAN_SPHINCS_SIGNATURE_LENGTH = 5646

describe('CoSignerPolicy', function () {
  async function fixture() {
    const [deployer, owner, cosigner, recipient, other] = await ethers.getSigners()

    // Deploy the SafePolicyGuard contract
    const { safePolicyGuard } = await deploySafePolicyGuard()

    // Deploy the Safe contracts
    const {
      safeProxyFactory,
      safe: safeSingleton,
      multiSend,
      compatibilityFallbackHandler
    } = await deploySafeContracts()
    const safe = await createSafe({
      owners: [owner],
      guard: ZeroAddress, // No guard at this point
      saltNonce: BigInt(0x6),
      safeProxyFactory,
      singleton: safeSingleton
    })

    // Deploy CoSignerPolicy contract
    const { coSignerPolicy } = await deployCoSignerPolicy()

    // Deploy MultiSendPolicy contract
    const { multiSendPolicy } = await deployMultiSendPolicy()

    // Deploy AllowPolicy contract
    const { allowPolicy } = await deployAllowPolicy()

    // Co-signers must be ERC-1271 contracts. These accept their EOA's ECDSA signature, optionally
    // padded, standing in for post-quantum signers.
    const { erc1271Signer: cosignerContract } = await deployTestERC1271Signer({ signer: await cosigner.getAddress() })
    const { erc1271Signer: otherContract } = await deployTestERC1271Signer({ signer: await other.getAddress() })

    // Fund the Safe with some ETH
    await owner.sendTransaction({
      to: await safe.getAddress(),
      value: ethers.parseEther('10')
    })

    return {
      deployer,
      owner,
      cosigner,
      cosignerContract,
      recipient,
      other,
      otherContract,
      safe,
      safeProxyFactory,
      safeSingleton,
      compatibilityFallbackHandler,
      safePolicyGuard,
      coSignerPolicy,
      multiSend,
      multiSendPolicy,
      allowPolicy
    }
  }

  describe('Integration with SafePolicyGuard', function () {
    it('Should allow transaction when co-signed by configured co-signer', async function () {
      const { owner, cosigner, cosignerContract, recipient, safePolicyGuard, safe, coSignerPolicy } =
        await loadFixture(fixture)

      const amount = ethers.parseEther('1')

      // Configure the co-signer policy
      const configurations = [
        createConfiguration({
          target: await recipient.getAddress(),
          policy: await coSignerPolicy.getAddress(),
          data: encodeCoSignerConfig(await cosignerContract.getAddress())
        })
      ]

      // Configure the policy, then enable the guard
      await enableGuard({ owners: [owner], safe, safePolicyGuard, configurations })

      // Get initial balances
      const initialRecipientBalance = await ethers.provider.getBalance(await recipient.getAddress())
      const initialSafeBalance = await ethers.provider.getBalance(await safe.getAddress())

      // Create the transaction data
      const txData: TransactionParametersWithNonce = {
        to: await recipient.getAddress(),
        value: amount,
        data: '0x',
        operation: 0, // CALL
        safeTxGas: 0,
        baseGas: 0,
        gasPrice: 0,
        gasToken: ZeroAddress,
        refundReceiver: ZeroAddress,
        nonce: await safe.nonce()
      }

      // Sign the transaction hash with the co-signer
      const cosignerSignature = await safeSignTypedData(cosigner, await safe.getAddress(), txData)

      // Execute the transaction with co-signer signature
      await execTransaction({
        owners: [owner],
        safe,
        to: await recipient.getAddress(),
        value: amount,
        additionalData: cosignerSignature.data
      })

      // Verify the transfer was successful
      const finalRecipientBalance = await ethers.provider.getBalance(await recipient.getAddress())
      const finalSafeBalance = await ethers.provider.getBalance(await safe.getAddress())

      expect(finalRecipientBalance - initialRecipientBalance).to.equal(amount)
      expect(initialSafeBalance - finalSafeBalance).to.equal(amount)
    })

    it('Should not allow transaction without co-signer signature', async function () {
      const { owner, cosignerContract, recipient, safePolicyGuard, safe, coSignerPolicy } = await loadFixture(fixture)

      const amount = ethers.parseEther('1')

      // Configure the co-signer policy
      const configurations = [
        createConfiguration({
          target: await recipient.getAddress(),
          selector: '0x00000000',
          policy: await coSignerPolicy.getAddress(),
          data: encodeCoSignerConfig(await cosignerContract.getAddress())
        })
      ]

      // Configure the policy, then enable the guard
      await enableGuard({ owners: [owner], safe, safePolicyGuard, configurations })

      // Try to execute the transaction without co-signer signature
      await expect(
        execTransaction({
          owners: [owner],
          safe,
          to: await recipient.getAddress(),
          value: amount,
          data: '0x'
        })
      )
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(await coSignerPolicy.getAddress(), coSignerPolicy.interface.encodeErrorResult('Unauthorized', []))
    })

    it('Should not allow transaction with wrong co-signer signature', async function () {
      const { owner, cosignerContract, recipient, other, safePolicyGuard, safe, coSignerPolicy } =
        await loadFixture(fixture)

      const amount = ethers.parseEther('1')

      // Configure the co-signer policy
      const configurations = [
        createConfiguration({
          target: await recipient.getAddress(),
          selector: '0x00000000',
          policy: await coSignerPolicy.getAddress(),
          data: encodeCoSignerConfig(await cosignerContract.getAddress())
        })
      ]

      // Configure the policy, then enable the guard
      await enableGuard({ owners: [owner], safe, safePolicyGuard, configurations })

      // Create the transaction data
      const txData: TransactionParametersWithNonce = {
        to: await recipient.getAddress(),
        value: amount,
        data: '0x',
        operation: 0, // CALL
        safeTxGas: 0,
        baseGas: 0,
        gasPrice: 0,
        gasToken: ZeroAddress,
        refundReceiver: ZeroAddress,
        nonce: await safe.nonce()
      }

      // Sign the transaction hash with the wrong co-signer
      const cosignerSignature = await safeSignTypedData(other, await safe.getAddress(), txData)

      // Try to execute the transaction with wrong co-signer signature
      await expect(
        execTransaction({
          owners: [owner],
          safe,
          to: await recipient.getAddress(),
          value: amount,
          additionalData: cosignerSignature.data
        })
      )
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(await coSignerPolicy.getAddress(), coSignerPolicy.interface.encodeErrorResult('Unauthorized', []))
    })

    it('Should allow transaction with different co-signers for different targets', async function () {
      const {
        owner,
        cosigner,
        cosignerContract,
        recipient,
        other,
        otherContract,
        safePolicyGuard,
        safe,
        coSignerPolicy
      } = await loadFixture(fixture)

      const amount = ethers.parseEther('1')

      // Configure the co-signer policy with different co-signers for different targets
      const configurations = [
        createConfiguration({
          target: await recipient.getAddress(),
          policy: await coSignerPolicy.getAddress(),
          data: encodeCoSignerConfig(await cosignerContract.getAddress())
        }),
        createConfiguration({
          target: await other.getAddress(),
          policy: await coSignerPolicy.getAddress(),
          data: encodeCoSignerConfig(await otherContract.getAddress())
        })
      ]

      // Configure the policy, then enable the guard
      await enableGuard({ owners: [owner], safe, safePolicyGuard, configurations })

      // Get initial balances
      const initialRecipientBalance = await ethers.provider.getBalance(await recipient.getAddress())
      const initialOtherBalance = await ethers.provider.getBalance(await other.getAddress())
      const initialSafeBalance = await ethers.provider.getBalance(await safe.getAddress())

      // Create and sign transaction for recipient
      const recipientTxData = {
        to: await recipient.getAddress(),
        value: amount,
        data: '0x',
        operation: 0,
        safeTxGas: 0,
        baseGas: 0,
        gasPrice: 0,
        gasToken: ZeroAddress,
        refundReceiver: ZeroAddress,
        nonce: await safe.nonce()
      }

      const recipientSignature = await safeSignTypedData(cosigner, await safe.getAddress(), recipientTxData)

      // Execute transaction to recipient
      await execTransaction({
        owners: [owner],
        safe,
        to: await recipient.getAddress(),
        value: amount,
        additionalData: recipientSignature.data
      })

      // Create and sign transaction for other
      const otherTxData = {
        to: await other.getAddress(),
        value: amount,
        data: '0x',
        operation: 0,
        safeTxGas: 0,
        baseGas: 0,
        gasPrice: 0,
        gasToken: ZeroAddress,
        refundReceiver: ZeroAddress,
        nonce: await safe.nonce()
      }

      const otherSignature = await safeSignTypedData(other, await safe.getAddress(), otherTxData)

      // Execute transaction to other
      await execTransaction({
        owners: [owner],
        safe,
        to: await other.getAddress(),
        value: amount,
        additionalData: otherSignature.data
      })

      // Get final balances
      const finalRecipientBalance = await ethers.provider.getBalance(await recipient.getAddress())
      const finalOtherBalance = await ethers.provider.getBalance(await other.getAddress())
      const finalSafeBalance = await ethers.provider.getBalance(await safe.getAddress())

      // Verify the transfers were successful
      expect(finalRecipientBalance - initialRecipientBalance).to.equal(amount)
      expect(finalOtherBalance - initialOtherBalance).to.equal(amount)
      expect(initialSafeBalance - finalSafeBalance).to.equal(amount * 2n)
    })

    it('Should reject a transaction when the configured co-signer is the zero address', async function () {
      // `configure` takes whatever address it is handed, so a Safe can configure the policy with no
      // co-signer at all. That has to fail closed at check time rather than accept any signature.
      const { owner, recipient, safePolicyGuard, safe, coSignerPolicy } = await loadFixture(fixture)

      await enableGuard({
        owners: [owner],
        safe,
        safePolicyGuard,
        configurations: [
          createConfiguration({
            target: await recipient.getAddress(),
            policy: await coSignerPolicy.getAddress(),
            data: encodeCoSignerConfig(ZeroAddress)
          })
        ]
      })

      await expect(
        execTransaction({ owners: [owner], safe, to: await recipient.getAddress(), value: ethers.parseEther('1') })
      )
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(
          await coSignerPolicy.getAddress(),
          coSignerPolicy.interface.encodeErrorResult('NoCosignerConfigured', [])
        )
    })

    it('Should reject an EOA co-signer, even with a valid ECDSA signature', async function () {
      // Only ERC-1271 is checked. `configure` accepts an address without code, but the check then
      // fails closed: an EOA's signature relies on secp256k1 and could be forged.
      const { owner, cosigner, recipient, safePolicyGuard, safe, coSignerPolicy } = await loadFixture(fixture)

      const amount = ethers.parseEther('1')
      await enableGuard({
        owners: [owner],
        safe,
        safePolicyGuard,
        configurations: [
          createConfiguration({
            target: await recipient.getAddress(),
            policy: await coSignerPolicy.getAddress(),
            data: encodeCoSignerConfig(await cosigner.getAddress())
          })
        ]
      })

      const transfer = buildSafeTransaction({
        to: await recipient.getAddress(),
        value: amount,
        data: '0x',
        nonce: await safe.nonce()
      })
      const coSignature = await safeSignTypedData(cosigner, await safe.getAddress(), transfer)
      // The signature is a valid 65-byte ECDSA signature by the configured co-signer.
      expect(ethers.dataLength(coSignature.data)).to.equal(65)
      expect(
        ethers.recoverAddress(
          await safe.getTransactionHash(
            transfer.to!,
            transfer.value!,
            transfer.data!,
            transfer.operation!,
            transfer.safeTxGas!,
            transfer.baseGas!,
            transfer.gasPrice!,
            transfer.gasToken!,
            transfer.refundReceiver!,
            transfer.nonce
          ),
          coSignature.data
        )
      ).to.equal(await cosigner.getAddress())

      await expect(
        execTransaction({
          owners: [owner],
          safe,
          to: await recipient.getAddress(),
          value: amount,
          additionalData: coSignature.data
        })
      )
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(await coSignerPolicy.getAddress(), coSignerPolicy.interface.encodeErrorResult('Unauthorized', []))
    })

    it('Should accept a co-signature the size of a leanSPHINCS signature', async function () {
      const { owner, cosigner, cosignerContract, recipient, safePolicyGuard, safe, coSignerPolicy } =
        await loadFixture(fixture)

      const amount = ethers.parseEther('1')
      await enableGuard({
        owners: [owner],
        safe,
        safePolicyGuard,
        configurations: [
          createConfiguration({
            target: await recipient.getAddress(),
            policy: await coSignerPolicy.getAddress(),
            data: encodeCoSignerConfig(await cosignerContract.getAddress())
          })
        ]
      })

      const transfer = buildSafeTransaction({
        to: await recipient.getAddress(),
        value: amount,
        data: '0x',
        nonce: await safe.nonce()
      })
      const { data: ecdsaSignature } = await safeSignTypedData(cosigner, await safe.getAddress(), transfer)
      const coSignature = ethers.concat([
        ecdsaSignature,
        ethers.randomBytes(LEAN_SPHINCS_SIGNATURE_LENGTH - ethers.dataLength(ecdsaSignature))
      ])
      expect(ethers.dataLength(coSignature)).to.equal(LEAN_SPHINCS_SIGNATURE_LENGTH)

      const before = await ethers.provider.getBalance(await recipient.getAddress())
      await execTransaction({
        owners: [owner],
        safe,
        to: await recipient.getAddress(),
        value: amount,
        additionalData: coSignature
      })
      expect((await ethers.provider.getBalance(await recipient.getAddress())) - before).to.equal(amount)
    })
  })

  describe('getCoSigner', function () {
    it("Should report the co-signer from the policy guard's configuration", async function () {
      const { deployer, owner, cosignerContract, recipient, safePolicyGuard, safe, coSignerPolicy } =
        await loadFixture(fixture)
      const accessSelector = await (await ethers.getContractFactory('TestAccessSelector')).deploy()
      const access = await accessSelector.create(await recipient.getAddress(), '0x00000000', SafeOperation.Call)

      await enableGuard({
        owners: [owner],
        safe,
        safePolicyGuard,
        configurations: [
          createConfiguration({
            target: await recipient.getAddress(),
            policy: await coSignerPolicy.getAddress(),
            data: encodeCoSignerConfig(await cosignerContract.getAddress())
          })
        ]
      })

      // Queried by `deployer`, not the guard: the namespace comes from the argument.
      expect(await coSignerPolicy.connect(deployer).getCoSigner(safePolicyGuard, safe, access)).to.equal(
        await cosignerContract.getAddress()
      )
      expect(await coSignerPolicy.connect(deployer).getCoSigner(deployer, safe, access)).to.equal(ZeroAddress)
    })
  })
  describe('Co-Signature Replay', function () {
    it('Should not let a batch spend the same co-signature more than once', async function () {
      const {
        owner,
        cosigner,
        cosignerContract,
        recipient,
        safePolicyGuard,
        safe,
        coSignerPolicy,
        multiSend,
        multiSendPolicy
      } = await loadFixture(fixture)

      const amount = ethers.parseEther('1')
      const multiSendSelector = multiSend.interface.getFunction('multiSend')?.selector

      const configurations = [
        createConfiguration({
          target: await recipient.getAddress(),
          policy: await coSignerPolicy.getAddress(),
          data: encodeCoSignerConfig(await cosignerContract.getAddress())
        }),
        createConfiguration({
          target: await multiSend.getAddress(),
          selector: multiSendSelector,
          operation: SafeOperation.DelegateCall,
          policy: await multiSendPolicy.getAddress()
        })
      ]
      await enableGuard({ owners: [owner], safe, safePolicyGuard, configurations })

      const nonce = await safe.nonce()

      // The co-signer authorises exactly one transfer of `amount`.
      const transfer: TransactionParametersWithNonce = buildSafeTransaction({
        to: await recipient.getAddress(),
        value: amount,
        data: '0x',
        nonce
      })
      const coSignature = await safeSignTypedData(cosigner, await safe.getAddress(), transfer)

      // The batch presents that same transfer three times, replaying the one co-signature. Every
      // occurrence derives the same hash, so each check would see a valid signature.
      const txs = [transfer, transfer, transfer]
      const multiSendTx = await buildMultiSendSafeTx(multiSend, txs, nonce)
      const combinedContext = ethers.solidityPacked(
        ['uint256', 'bytes', 'uint256', 'bytes', 'uint256', 'bytes'],
        [
          ethers.dataLength(coSignature.data),
          coSignature.data,
          ethers.dataLength(coSignature.data),
          coSignature.data,
          ethers.dataLength(coSignature.data),
          coSignature.data
        ]
      )

      const initialSafeBalance = await ethers.provider.getBalance(await safe.getAddress())

      await expect(
        execTransaction({
          owners: [owner],
          safe,
          to: await multiSend.getAddress(),
          data: multiSendTx.data,
          operation: SafeOperation.DelegateCall,
          additionalData: combinedContext
        })
      ).to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')

      expect(await ethers.provider.getBalance(await safe.getAddress())).to.equal(initialSafeBalance)
    })

    it('Should record a co-signature as spent once used', async function () {
      const { owner, cosigner, cosignerContract, recipient, safePolicyGuard, safe, coSignerPolicy } =
        await loadFixture(fixture)

      const amount = ethers.parseEther('1')
      const configurations = [
        createConfiguration({
          target: await recipient.getAddress(),
          policy: await coSignerPolicy.getAddress(),
          data: encodeCoSignerConfig(await cosignerContract.getAddress())
        })
      ]
      await enableGuard({ owners: [owner], safe, safePolicyGuard, configurations })

      const nonce = await safe.nonce()
      const transfer: TransactionParametersWithNonce = buildSafeTransaction({
        to: await recipient.getAddress(),
        value: amount,
        data: '0x',
        nonce
      })
      const safeTxHash = await safe.getTransactionHash(
        transfer.to!,
        transfer.value!,
        transfer.data!,
        transfer.operation!,
        transfer.safeTxGas!,
        transfer.baseGas!,
        transfer.gasPrice!,
        transfer.gasToken!,
        transfer.refundReceiver!,
        nonce
      )
      const coSignature = await safeSignTypedData(cosigner, await safe.getAddress(), transfer)

      expect(await coSignerPolicy.isCoSignatureSpent(safePolicyGuard, safe, safeTxHash)).to.equal(false)

      await execTransaction({
        owners: [owner],
        safe,
        to: await recipient.getAddress(),
        value: amount,
        additionalData: coSignature.data
      })

      expect(await coSignerPolicy.isCoSignatureSpent(safePolicyGuard, safe, safeTxHash)).to.equal(true)
    })
  })

  describe('Module path', function () {
    it('Should reject the module transaction path', async function () {
      const { safe, coSignerPolicy } = await loadFixture(fixture)
      await expect(
        coSignerPolicy.checkTransaction(safe, randomAddress(), 0n, '0x', SafeOperation.Call, randomAddress(), '0x', 0n)
      ).to.be.revertedWithCustomError(coSignerPolicy, 'ModulePathUnsupported')
    })

    it('Should not let a module reuse a pre-approval', async function () {
      const {
        owner,
        cosigner,
        recipient,
        other,
        safe,
        safeProxyFactory,
        safeSingleton,
        compatibilityFallbackHandler,
        safePolicyGuard,
        coSignerPolicy,
        allowPolicy
      } = await loadFixture(fixture)
      const safeAddress = await safe.getAddress()
      const recipientAddress = await recipient.getAddress()
      const amount = ethers.parseEther('1')
      const { chainId } = await ethers.provider.getNetwork()

      // The co-signer is itself a Safe, owned by `cosigner`.
      const cosignerSafe = await createSafe({
        owners: [cosigner],
        guard: ZeroAddress,
        saltNonce: BigInt(0x7),
        fallbackHandler: await compatibilityFallbackHandler.getAddress(),
        safeProxyFactory,
        singleton: safeSingleton
      })
      const cosignerSafeAddress = await cosignerSafe.getAddress()
      const signMessageLib = await (
        await ethers.getContractFactory(SignMessageLibArtifact.abi, SignMessageLibArtifact.bytecode)
      ).deploy()
      const testModule = (await (await ethers.getContractFactory('TestModule')).deploy()) as unknown as TestModule

      // Transfers to `recipient` require the co-signer Safe. Transfers to `other` are always
      // allowed, so the Safe can execute an unrelated owner transaction at any nonce. The module
      // is enabled and the guard is installed on both paths.
      await enableGuard({
        owners: [owner],
        safe,
        safePolicyGuard,
        configurations: [
          createConfiguration({
            target: recipientAddress,
            policy: await coSignerPolicy.getAddress(),
            data: encodeCoSignerConfig(cosignerSafeAddress)
          }),
          createConfiguration({ target: await other.getAddress(), policy: await allowPolicy.getAddress() })
        ],
        module: await testModule.getAddress(),
        moduleGuard: true
      })

      // The co-signer Safe pre-approves transaction T for the Safe's current nonce `n`. A Safe
      // signs using `SignMessageLib.signMessage`, which stores the hash on-chain.
      const nonce = await safe.nonce()
      const transfer = buildSafeTransaction({ to: recipientAddress, value: amount, data: '0x', nonce })
      const safeTxHash = await safe.getTransactionHash(
        transfer.to!,
        transfer.value!,
        transfer.data!,
        transfer.operation!,
        transfer.safeTxGas!,
        transfer.baseGas!,
        transfer.gasPrice!,
        transfer.gasToken!,
        transfer.refundReceiver!,
        nonce
      )
      const message = ethers.AbiCoder.defaultAbiCoder().encode(['bytes32'], [safeTxHash])
      await execTransaction({
        owners: [cosigner],
        safe: cosignerSafe,
        to: await signMessageLib.getAddress(),
        data: signMessageLib.interface.encodeFunctionData('signMessage', [message]),
        operation: SafeOperation.DelegateCall
      })
      expect(
        await cosignerSafe.signedMessages(await calculateSafeMessageHash(cosignerSafeAddress, message, Number(chainId)))
      ).to.equal(1n)
      // The pre-approval is valid. Only the module path check keeps it from being used.
      const erc1271 = new ethers.Contract(
        cosignerSafeAddress,
        ['function isValidSignature(bytes32, bytes) view returns (bytes4)'],
        ethers.provider
      )
      expect(await erc1271.isValidSignature(safeTxHash, '0x')).to.equal('0x1626ba7e')

      // An unrelated owner transaction uses nonce `n`. T was never executed, so its pre-approval
      // is still unspent, and `nonce() - 1` now points at it.
      await execTransaction({ owners: [owner], safe, to: await other.getAddress() })
      expect(await safe.nonce()).to.equal(nonce + 1n)
      expect(await coSignerPolicy.isCoSignatureSpent(safePolicyGuard, safe, safeTxHash)).to.equal(false)

      // `other` is not an owner and holds no approval. It only calls the module.
      const before = await ethers.provider.getBalance(recipientAddress)
      await expect(testModule.connect(other).executeTx(safeAddress, recipientAddress, amount, '0x', SafeOperation.Call))
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(
          await coSignerPolicy.getAddress(),
          coSignerPolicy.interface.encodeErrorResult('ModulePathUnsupported', [])
        )
      expect(await ethers.provider.getBalance(recipientAddress)).to.equal(before)
      expect(await coSignerPolicy.isCoSignatureSpent(safePolicyGuard, safe, safeTxHash)).to.equal(false)
    })
  })
})
