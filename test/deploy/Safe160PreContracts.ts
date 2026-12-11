import { ethers } from 'hardhat'

import {
  ILeanSphincsSignerFactory,
  ILeanSphincsSignerFactory__factory,
  IMinimalFallbackHandler,
  IMinimalFallbackHandler__factory
} from '../../typechain-types'
import LeanSphincs from './safe-1.6.0-pre/LeanSphincs.json'
import LeanSphincsSignerFactory from './safe-1.6.0-pre/LeanSphincsSignerFactory.json'
import MinimalFallbackHandler from './safe-1.6.0-pre/MinimalFallbackHandler.json'

/**
 * Deploys the Safe v1.6.0 contracts the post-quantum example needs, from the bytecode in
 * `./safe-1.6.0-pre/` (see its README). Remove once v1.6.0 is released, and deploy them from
 * `@safe-global/safe-smart-account` like the other Safe contracts.
 */
export async function deploy() {
  const [deployer] = await ethers.getSigners()
  const create = async (bytecode: string, args: string = '0x') => {
    const tx = await deployer.sendTransaction({ data: ethers.concat([bytecode, args]) })
    const receipt = await tx.wait()
    if (!receipt?.contractAddress) throw new Error('deployment failed')
    return receipt.contractAddress
  }

  const verifier = await create(LeanSphincs.bytecode)
  const leanSphincsSignerFactory: ILeanSphincsSignerFactory = ILeanSphincsSignerFactory__factory.connect(
    await create(LeanSphincsSignerFactory.bytecode, ethers.AbiCoder.defaultAbiCoder().encode(['address'], [verifier])),
    deployer
  )
  const minimalFallbackHandler: IMinimalFallbackHandler = IMinimalFallbackHandler__factory.connect(
    await create(MinimalFallbackHandler.bytecode),
    deployer
  )

  return { leanSphincsSignerFactory, minimalFallbackHandler }
}
