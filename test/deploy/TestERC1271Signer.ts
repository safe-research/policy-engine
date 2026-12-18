import { ContractRunner } from 'ethers'
import { ethers } from 'hardhat'

import { TestERC1271Signer } from '../../typechain-types'

export type DeployOptions = {
  signer: string
  runner?: ContractRunner
}

/**
 * Deploys an ERC-1271 co-signer that accepts `signer`'s ECDSA signature, optionally padded. It is
 * not deployed deterministically, so several can be deployed for the same signer.
 */
export async function deploy({ signer, runner }: DeployOptions) {
  const testERC1271Signer = await ethers.getContractFactory('TestERC1271Signer')
  const factory = runner ? testERC1271Signer.connect(runner) : testERC1271Signer
  const erc1271Signer = (await factory.deploy(signer)) as unknown as TestERC1271Signer
  await erc1271Signer.waitForDeployment()

  return {
    erc1271Signer
  }
}
