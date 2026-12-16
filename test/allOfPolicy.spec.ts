import { impersonateAccount, loadFixture, setBalance } from '@nomicfoundation/hardhat-network-helpers'
import { expect } from 'chai'
import { BytesLike, ZeroAddress } from 'ethers'
import { ethers } from 'hardhat'

import {
  buildMultiSendSafeTx,
  buildSafeTransaction,
  createConfiguration,
  createSafe,
  enableGuard,
  encodeAllOfConfig,
  encodeAllOfContext,
  encodeAllowlistConfig,
  encodeCoSignerConfig,
  encodeModuleConfig,
  execTransaction,
  Permission,
  randomAddress,
  safeSignTypedData,
  SafeOperation
} from '../src/utils'
import { MockPolicy, Safe } from '../typechain-types'
import {
  deployAllOfPolicy,
  deployAllowedModulePolicy,
  deployAllowPolicy,
  deployCoSignerPolicy,
  deployDenyPolicy,
  deployERC20TransferPolicy,
  deployMultiSendPolicy,
  deploySafeContracts,
  deploySafePolicyGuard,
  deployTestERC1271Signer
} from './deploy'

describe('AllOfPolicy', function () {
  async function fixture() {
    const [deployer, owner, cosigner, recipient, other] = await ethers.getSigners()

    // Deploy the SafePolicyGuard contract, and the combiner bound to it
    const { safePolicyGuard } = await deploySafePolicyGuard()
    const { allOfPolicy } = await deployAllOfPolicy({ guard: safePolicyGuard })

    // Deploy the Safe contracts
    const { safeProxyFactory, safe: safeSingleton, multiSend } = await deploySafeContracts()
    const safe = await createSafe({
      owners: [owner],
      guard: ZeroAddress, // No guard at this point
      saltNonce: BigInt(0xa110f),
      safeProxyFactory,
      singleton: safeSingleton
    })

    // Deploy the child policies
    const { allowPolicy } = await deployAllowPolicy()
    const { denyPolicy } = await deployDenyPolicy()
    const { coSignerPolicy } = await deployCoSignerPolicy()
    const { allowedModulePolicy } = await deployAllowedModulePolicy()

    // The co-signer is a contract that accepts the `cosigner` key's signature
    const { erc1271Signer: cosignerContract } = await deployTestERC1271Signer({ signer: await cosigner.getAddress() })
    const { multiSendPolicy } = await deployMultiSendPolicy()

    // Deploy Test Access Selector and Test Module
    const accessSelector = await (await ethers.getContractFactory('TestAccessSelector')).deploy()
    const testModule = await (await ethers.getContractFactory('TestModule')).deploy()

    // Fund the Safe
    await owner.sendTransaction({ to: await safe.getAddress(), value: ethers.parseEther('10') })

    // The guard, as a signer, for calling the combiner directly
    await impersonateAccount(await safePolicyGuard.getAddress())
    await setBalance(await safePolicyGuard.getAddress(), ethers.parseEther('1'))
    const guard = await ethers.getSigner(await safePolicyGuard.getAddress())

    return {
      deployer,
      owner,
      cosigner,
      cosignerContract,
      recipient,
      other,
      guard,
      safePolicyGuard,
      allOfPolicy,
      safe,
      multiSend,
      allowPolicy,
      denyPolicy,
      coSignerPolicy,
      allowedModulePolicy,
      multiSendPolicy,
      accessSelector,
      testModule
    }
  }

  /**
   * Deploys a fresh `MockPolicy`, so a test can give one child behaviour without affecting others.
   * @param above When set, keep deploying until the mock's address is above it, so that the mock is
   *        checked after the child at `above`. Children are checked in ascending address order.
   */
  async function deployMock(above?: string): Promise<MockPolicy> {
    const factory = await ethers.getContractFactory('MockPolicy')
    for (;;) {
      const mock = (await factory.deploy()) as unknown as MockPolicy
      if (above === undefined || BigInt(await mock.getAddress()) > BigInt(above)) {
        return mock
      }
    }
  }

  /**
   * Encodes `AllOfPolicy` configuration data with the children in exactly the given order, for
   * tests that need a list `encodeAllOfConfig` would not produce.
   */
  function encodeRawAllOfConfig(policies: string[], configurations: BytesLike[]): string {
    return ethers.AbiCoder.defaultAbiCoder().encode(['address[]', 'bytes[]'], [policies, configurations])
  }

  /**
   * Builds and co-signs a plain transfer from the Safe at its current nonce.
   */
  async function coSignedTransfer(cosigner: Awaited<ReturnType<typeof fixture>>['cosigner'], safe: Safe, to: string) {
    const transfer = buildSafeTransaction({ to, value: ethers.parseEther('1'), nonce: await safe.nonce() })
    const { data: coSignature } = await safeSignTypedData(cosigner, await safe.getAddress(), transfer)
    return { transfer, coSignature }
  }

  describe('Constructor', function () {
    it('Should reject the zero address as guard', async function () {
      const { allOfPolicy } = await loadFixture(fixture)

      const factory = await ethers.getContractFactory('AllOfPolicy')
      await expect(factory.deploy(ZeroAddress)).to.be.revertedWithCustomError(allOfPolicy, 'InvalidConfiguration')
    })

    it('Should be bound to the guard', async function () {
      const { safePolicyGuard, allOfPolicy } = await loadFixture(fixture)

      expect(await allOfPolicy.GUARD()).to.equal(await safePolicyGuard.getAddress())
    })
  })

  describe('Configuration', function () {
    it('Should store the children and forward each configuration to its child', async function () {
      const { cosignerContract, guard, safe, allOfPolicy, allowPolicy, coSignerPolicy, accessSelector } =
        await loadFixture(fixture)

      const access = await accessSelector.create(randomAddress(), '0x00000000', SafeOperation.Call)
      const children = [
        { policy: await coSignerPolicy.getAddress(), data: encodeCoSignerConfig(await cosignerContract.getAddress()) },
        { policy: await allowPolicy.getAddress() }
      ]

      await allOfPolicy.connect(guard).configure(safe, access, encodeAllOfConfig(children))

      const sorted = children.map(({ policy }) => policy).sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : 1))
      expect(await allOfPolicy.getPolicies(safe, access)).to.deep.equal(sorted)
      // The child sees the combiner as its policy guard.
      expect(await coSignerPolicy.getCoSigner(allOfPolicy, safe, access)).to.equal(await cosignerContract.getAddress())
    })

    it('Should replace the children on reconfiguration', async function () {
      const { guard, safe, allOfPolicy, allowPolicy, denyPolicy, accessSelector } = await loadFixture(fixture)

      const access = await accessSelector.create(randomAddress(), '0x00000000', SafeOperation.Call)
      const mock = await deployMock()

      await allOfPolicy
        .connect(guard)
        .configure(
          safe,
          access,
          encodeAllOfConfig([{ policy: await allowPolicy.getAddress() }, { policy: await denyPolicy.getAddress() }])
        )
      await allOfPolicy.connect(guard).configure(safe, access, encodeAllOfConfig([{ policy: await mock.getAddress() }]))

      expect(await allOfPolicy.getPolicies(safe, access)).to.deep.equal([await mock.getAddress()])
    })

    it('Should leave it to each child whether reconfiguration clears its earlier state', async function () {
      const { guard, safe, allOfPolicy, accessSelector } = await loadFixture(fixture)

      // `ERC20TransferPolicy` only writes the recipients it is given, so reconfiguring it through the
      // combiner to allow `b` keeps `a` allowed, as configuring it directly would.
      const { erc20TransferPolicy } = await deployERC20TransferPolicy()
      const token = randomAddress()
      const [a, b] = [randomAddress(), randomAddress()]
      const access = await accessSelector.create(token, '0xa9059cbb', SafeOperation.Call)
      const configure = async (recipient: string) =>
        allOfPolicy
          .connect(guard)
          .configure(
            safe,
            access,
            encodeAllOfConfig([
              { policy: await erc20TransferPolicy.getAddress(), data: encodeAllowlistConfig([recipient]) }
            ])
          )

      await configure(a)
      await configure(b)

      for (const recipient of [a, b]) {
        expect(await erc20TransferPolicy.getRecipientPermission(allOfPolicy, safe, token, recipient)).to.equal(
          Permission.Always
        )
      }
    })

    it('Should keep separate children for each Safe and access selector', async function () {
      const { guard, safe, other, allOfPolicy, allowPolicy, denyPolicy, accessSelector } = await loadFixture(fixture)

      const access = await accessSelector.create(randomAddress(), '0x00000000', SafeOperation.Call)
      const otherAccess = await accessSelector.createFallback(SafeOperation.Call)

      await allOfPolicy
        .connect(guard)
        .configure(safe, access, encodeAllOfConfig([{ policy: await allowPolicy.getAddress() }]))
      await allOfPolicy
        .connect(guard)
        .configure(safe, otherAccess, encodeAllOfConfig([{ policy: await denyPolicy.getAddress() }]))

      expect(await allOfPolicy.getPolicies(safe, access)).to.deep.equal([await allowPolicy.getAddress()])
      expect(await allOfPolicy.getPolicies(safe, otherAccess)).to.deep.equal([await denyPolicy.getAddress()])
      expect(await allOfPolicy.getPolicies(other, access)).to.deep.equal([])
    })

    it('Should only accept configuration from the guard', async function () {
      const { other, safe, allOfPolicy, allowPolicy, accessSelector } = await loadFixture(fixture)

      const access = await accessSelector.create(randomAddress(), '0x00000000', SafeOperation.Call)

      await expect(
        allOfPolicy
          .connect(other)
          .configure(safe, access, encodeAllOfConfig([{ policy: await allowPolicy.getAddress() }]))
      ).to.be.revertedWithCustomError(allOfPolicy, 'OnlyGuard')
    })

    describe('Invalid configurations', function () {
      async function invalidFixture() {
        const context = await loadFixture(fixture)
        const { allowPolicy, denyPolicy, accessSelector } = context
        const [low, high] = [await allowPolicy.getAddress(), await denyPolicy.getAddress()].sort((a, b) =>
          BigInt(a) < BigInt(b) ? -1 : 1
        )
        const access = await accessSelector.create(randomAddress(), '0x00000000', SafeOperation.Call)
        return { ...context, low, high, access }
      }

      it('Should reject an empty list of children', async function () {
        const { guard, safe, allOfPolicy, access } = await invalidFixture()

        await expect(
          allOfPolicy.connect(guard).configure(safe, access, encodeRawAllOfConfig([], []))
        ).to.be.revertedWithCustomError(allOfPolicy, 'InvalidConfiguration')
      })

      it('Should reject a configuration count that does not match the children', async function () {
        const { guard, safe, allOfPolicy, access, low, high } = await invalidFixture()

        await expect(
          allOfPolicy.connect(guard).configure(safe, access, encodeRawAllOfConfig([low, high], ['0x']))
        ).to.be.revertedWithCustomError(allOfPolicy, 'InvalidConfiguration')
      })

      it('Should reject children that are not in ascending address order', async function () {
        const { guard, safe, allOfPolicy, access, low, high } = await invalidFixture()

        await expect(
          allOfPolicy.connect(guard).configure(safe, access, encodeRawAllOfConfig([high, low], ['0x', '0x']))
        ).to.be.revertedWithCustomError(allOfPolicy, 'InvalidConfiguration')
      })

      it('Should reject a duplicate child', async function () {
        const { guard, safe, allOfPolicy, access, low } = await invalidFixture()

        await expect(
          allOfPolicy.connect(guard).configure(safe, access, encodeRawAllOfConfig([low, low], ['0x', '0x']))
        ).to.be.revertedWithCustomError(allOfPolicy, 'InvalidConfiguration')
      })

      it('Should reject the zero address as a child', async function () {
        const { guard, safe, allOfPolicy, access, low } = await invalidFixture()

        await expect(
          allOfPolicy.connect(guard).configure(safe, access, encodeRawAllOfConfig([ZeroAddress, low], ['0x', '0x']))
        ).to.be.revertedWithCustomError(allOfPolicy, 'InvalidConfiguration')
      })

      it('Should reject a child with no code', async function () {
        const { guard, safe, allOfPolicy, access } = await invalidFixture()

        await expect(
          allOfPolicy.connect(guard).configure(safe, access, encodeRawAllOfConfig([randomAddress()], ['0x']))
        ).to.be.revertedWithCustomError(allOfPolicy, 'InvalidConfiguration')
      })

      it('Should reject itself as a child', async function () {
        const { guard, safe, allOfPolicy, access } = await invalidFixture()

        await expect(
          allOfPolicy
            .connect(guard)
            .configure(safe, access, encodeRawAllOfConfig([await allOfPolicy.getAddress()], ['0x']))
        ).to.be.revertedWithCustomError(allOfPolicy, 'InvalidConfiguration')
      })

      it('Should reject the guard as a child', async function () {
        const { guard, safe, allOfPolicy, access } = await invalidFixture()

        await expect(
          allOfPolicy.connect(guard).configure(safe, access, encodeRawAllOfConfig([guard.address], ['0x']))
        ).to.be.revertedWithCustomError(allOfPolicy, 'InvalidConfiguration')
      })

      it('Should reject a configuration a child does not accept', async function () {
        const { guard, safe, allOfPolicy, access } = await invalidFixture()

        const mock = await deployMock()
        await mock.setRevertConfigure(true)

        await expect(
          allOfPolicy.connect(guard).configure(safe, access, encodeAllOfConfig([{ policy: await mock.getAddress() }]))
        ).to.be.revertedWithCustomError(allOfPolicy, 'InvalidConfiguration')
      })

      it('Should fail when another combiner is a child', async function () {
        const { guard, safe, safePolicyGuard, allOfPolicy, access } = await invalidFixture()

        // Another instance bound to the same guard: it sees the outer combiner as its caller.
        const inner = await (await ethers.getContractFactory('AllOfPolicy')).deploy(safePolicyGuard)

        await expect(
          allOfPolicy
            .connect(guard)
            .configure(safe, access, encodeAllOfConfig([{ policy: await inner.getAddress(), data: '0x' }]))
        ).to.be.revertedWithCustomError(inner, 'OnlyGuard')
      })
    })
  })

  describe('Transaction check', function () {
    it('Should only accept checks from the guard', async function () {
      const { other, safe, allOfPolicy, accessSelector } = await loadFixture(fixture)

      const to = randomAddress()
      const access = await accessSelector.create(to, '0x00000000', SafeOperation.Call)

      await expect(
        allOfPolicy.connect(other).checkTransaction(safe, to, 0, '0x', SafeOperation.Call, ZeroAddress, '0x', access)
      ).to.be.revertedWithCustomError(allOfPolicy, 'OnlyGuard')
    })

    it('Should deny a Safe and access selector with no children configured', async function () {
      const { guard, safe, allOfPolicy, accessSelector } = await loadFixture(fixture)

      const to = randomAddress()
      const access = await accessSelector.create(to, '0x00000000', SafeOperation.Call)

      await expect(
        allOfPolicy.connect(guard).checkTransaction(safe, to, 0, '0x', SafeOperation.Call, ZeroAddress, '0x', access)
      ).to.be.revertedWithCustomError(allOfPolicy, 'InvalidConfiguration')
    })

    it('Should allow a transaction every child allows', async function () {
      const {
        owner,
        cosigner,
        cosignerContract,
        recipient,
        safePolicyGuard,
        safe,
        allOfPolicy,
        allowPolicy,
        coSignerPolicy
      } = await loadFixture(fixture)

      const children = [
        { policy: await coSignerPolicy.getAddress(), data: encodeCoSignerConfig(await cosignerContract.getAddress()) },
        { policy: await allowPolicy.getAddress() }
      ]
      const configurations = [
        createConfiguration({
          target: await recipient.getAddress(),
          policy: await allOfPolicy.getAddress(),
          data: encodeAllOfConfig(children)
        })
      ]
      await enableGuard({ owners: [owner], safe, safePolicyGuard, configurations })

      const { transfer, coSignature } = await coSignedTransfer(cosigner, safe, await recipient.getAddress())
      const initialBalance = await ethers.provider.getBalance(recipient)

      await execTransaction({
        owners: [owner],
        safe,
        to: transfer.to,
        value: transfer.value,
        additionalData: encodeAllOfContext([
          { policy: await coSignerPolicy.getAddress(), context: coSignature },
          { policy: await allowPolicy.getAddress() }
        ])
      })

      expect((await ethers.provider.getBalance(recipient)) - initialBalance).to.equal(transfer.value)
    })

    it('Should deny a transaction when a child returns the wrong magic value', async function () {
      const { owner, recipient, safePolicyGuard, safe, allOfPolicy, allowPolicy, denyPolicy } =
        await loadFixture(fixture)

      const configurations = [
        createConfiguration({
          target: await recipient.getAddress(),
          policy: await allOfPolicy.getAddress(),
          data: encodeAllOfConfig([
            { policy: await allowPolicy.getAddress() },
            { policy: await denyPolicy.getAddress() }
          ])
        })
      ]
      await enableGuard({ owners: [owner], safe, safePolicyGuard, configurations })

      await expect(execTransaction({ owners: [owner], safe, to: await recipient.getAddress() }))
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(
          await allOfPolicy.getAddress(),
          allOfPolicy.interface.encodeErrorResult('ChildDenied', [await denyPolicy.getAddress(), '0x'])
        )
    })

    it("Should forward a child's revert data", async function () {
      const { owner, recipient, safePolicyGuard, safe, allOfPolicy, allowPolicy } = await loadFixture(fixture)

      const mock = await deployMock()
      const configurations = [
        createConfiguration({
          target: await recipient.getAddress(),
          policy: await allOfPolicy.getAddress(),
          data: encodeAllOfConfig([{ policy: await allowPolicy.getAddress() }, { policy: await mock.getAddress() }])
        })
      ]
      await enableGuard({ owners: [owner], safe, safePolicyGuard, configurations })
      await mock.setRevertCheckWithReason(true)

      await expect(execTransaction({ owners: [owner], safe, to: await recipient.getAddress() }))
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(
          await allOfPolicy.getAddress(),
          allOfPolicy.interface.encodeErrorResult('ChildDenied', [
            await mock.getAddress(),
            mock.interface.encodeErrorResult('MockDenied', [42])
          ])
        )
    })

    it('Should deny a context with the wrong number of entries', async function () {
      const { owner, recipient, safePolicyGuard, safe, allOfPolicy, allowPolicy, denyPolicy } =
        await loadFixture(fixture)

      const configurations = [
        createConfiguration({
          target: await recipient.getAddress(),
          policy: await allOfPolicy.getAddress(),
          data: encodeAllOfConfig([
            { policy: await allowPolicy.getAddress() },
            { policy: await denyPolicy.getAddress() }
          ])
        })
      ]
      await enableGuard({ owners: [owner], safe, safePolicyGuard, configurations })

      await expect(
        execTransaction({
          owners: [owner],
          safe,
          to: await recipient.getAddress(),
          additionalData: encodeAllOfContext([{ policy: await allowPolicy.getAddress() }])
        })
      )
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(await allOfPolicy.getAddress(), allOfPolicy.interface.encodeErrorResult('InvalidContext', []))
    })

    it('Should deny a malformed context', async function () {
      const { owner, recipient, safePolicyGuard, safe, allOfPolicy, allowPolicy } = await loadFixture(fixture)

      const configurations = [
        createConfiguration({
          target: await recipient.getAddress(),
          policy: await allOfPolicy.getAddress(),
          data: encodeAllOfConfig([{ policy: await allowPolicy.getAddress() }])
        })
      ]
      await enableGuard({ owners: [owner], safe, safePolicyGuard, configurations })

      // Not an ABI-encoded `bytes[]`, so decoding it reverts without data.
      await expect(execTransaction({ owners: [owner], safe, to: await recipient.getAddress(), additionalData: '0x01' }))
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(await allOfPolicy.getAddress(), '0x')
    })

    it('Should roll back a spent co-signature when a later child denies', async function () {
      const { owner, cosigner, cosignerContract, recipient, safePolicyGuard, safe, allOfPolicy, coSignerPolicy } =
        await loadFixture(fixture)

      // Above the co-signer policy, so it is checked after the co-signature is spent.
      const mock = await deployMock(await coSignerPolicy.getAddress())
      const configurations = [
        createConfiguration({
          target: await recipient.getAddress(),
          policy: await allOfPolicy.getAddress(),
          data: encodeAllOfConfig([
            {
              policy: await coSignerPolicy.getAddress(),
              data: encodeCoSignerConfig(await cosignerContract.getAddress())
            },
            { policy: await mock.getAddress() }
          ])
        })
      ]
      await enableGuard({ owners: [owner], safe, safePolicyGuard, configurations })
      await mock.setRevertTransaction(true)

      const { transfer, coSignature } = await coSignedTransfer(cosigner, safe, await recipient.getAddress())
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
        transfer.nonce
      )

      await expect(
        execTransaction({
          owners: [owner],
          safe,
          to: transfer.to,
          value: transfer.value,
          additionalData: encodeAllOfContext([
            { policy: await coSignerPolicy.getAddress(), context: coSignature },
            { policy: await mock.getAddress() }
          ])
        })
      )
        .to.be.revertedWithCustomError(safePolicyGuard, 'PolicyReverted')
        .withArgs(
          await allOfPolicy.getAddress(),
          allOfPolicy.interface.encodeErrorResult('ChildDenied', [await mock.getAddress(), '0x'])
        )

      expect(await coSignerPolicy.isCoSignatureSpent(allOfPolicy, safe, safeTxHash)).to.equal(false)
    })

    it('Should give every child an empty context on the module path', async function () {
      const { owner, recipient, safePolicyGuard, safe, allOfPolicy, allowPolicy, allowedModulePolicy, testModule } =
        await loadFixture(fixture)

      const moduleAddress = await testModule.getAddress()
      const configurations = [
        createConfiguration({
          target: await recipient.getAddress(),
          policy: await allOfPolicy.getAddress(),
          data: encodeAllOfConfig([
            { policy: await allowedModulePolicy.getAddress(), data: encodeModuleConfig(moduleAddress) },
            { policy: await allowPolicy.getAddress() }
          ])
        })
      ]
      await enableGuard({
        owners: [owner],
        safe,
        safePolicyGuard,
        configurations,
        module: moduleAddress,
        moduleGuard: true
      })

      const amount = ethers.parseEther('1')
      const initialBalance = await ethers.provider.getBalance(recipient)

      await testModule.executeTx(safe, await recipient.getAddress(), amount, '0x', SafeOperation.Call)

      expect((await ethers.provider.getBalance(recipient)) - initialBalance).to.equal(amount)
    })

    it('Should check each sub-transaction of a batch against its own children', async function () {
      const {
        owner,
        cosigner,
        cosignerContract,
        recipient,
        other,
        safePolicyGuard,
        safe,
        allOfPolicy,
        allowPolicy,
        coSignerPolicy,
        multiSend,
        multiSendPolicy
      } = await loadFixture(fixture)

      const children = [
        { policy: await coSignerPolicy.getAddress(), data: encodeCoSignerConfig(await cosignerContract.getAddress()) },
        { policy: await allowPolicy.getAddress() }
      ]
      const configurations = [
        // `MultiSendPolicy` goes on the `multiSend` key directly, never under the combiner.
        createConfiguration({
          target: await multiSend.getAddress(),
          selector: multiSend.interface.getFunction('multiSend')!.selector,
          operation: SafeOperation.DelegateCall,
          policy: await multiSendPolicy.getAddress()
        }),
        ...[recipient, other].map(async (to) =>
          createConfiguration({
            target: await to.getAddress(),
            policy: await allOfPolicy.getAddress(),
            data: encodeAllOfConfig(children)
          })
        )
      ]
      await enableGuard({
        owners: [owner],
        safe,
        safePolicyGuard,
        configurations: await Promise.all(configurations)
      })

      // Each sub-transaction is co-signed separately, with the batch's nonce.
      const nonce = await safe.nonce()
      const txs = [recipient, other].map(async (to) => {
        const tx = buildSafeTransaction({ to: await to.getAddress(), value: ethers.parseEther('1'), nonce })
        const { data: coSignature } = await safeSignTypedData(cosigner, await safe.getAddress(), tx)
        const context = encodeAllOfContext([
          { policy: await coSignerPolicy.getAddress(), context: coSignature },
          { policy: await allowPolicy.getAddress() }
        ])
        return { tx, context }
      })
      const batch = await Promise.all(txs)
      const multiSendTx = await buildMultiSendSafeTx(
        multiSend,
        batch.map(({ tx }) => tx),
        nonce
      )
      // Sub-transaction contexts are matched by position, each prefixed with its length.
      const batchContext = ethers.concat(
        batch.flatMap(({ context }) => [ethers.toBeHex(ethers.dataLength(context), 32), context])
      )

      const initialBalance = await ethers.provider.getBalance(other)

      await execTransaction({
        owners: [owner],
        safe,
        to: await multiSend.getAddress(),
        data: multiSendTx.data,
        operation: SafeOperation.DelegateCall,
        additionalData: batchContext
      })

      expect((await ethers.provider.getBalance(other)) - initialBalance).to.equal(ethers.parseEther('1'))
    })
  })
})
