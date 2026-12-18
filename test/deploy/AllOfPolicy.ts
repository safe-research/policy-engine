import { AddressLike, ContractRunner } from 'ethers'
import { ethers } from 'hardhat'

import { AllOfPolicy } from '../../typechain-types'
import { deterministicDeployment } from './util/create2'

export type DeployOptions = {
  guard: AddressLike
  runner?: ContractRunner
}

export async function deploy({ guard, runner }: DeployOptions) {
  const allOfPolicyFactory = await ethers.getContractFactory('AllOfPolicy')
  const factory = runner ? allOfPolicyFactory.connect(runner) : allOfPolicyFactory
  const allOfPolicy = (await deterministicDeployment(factory, [
    await ethers.resolveAddress(guard)
  ])) as unknown as AllOfPolicy

  return {
    allOfPolicy
  }
}
