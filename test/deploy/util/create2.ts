import type { BytesLike, ContractFactory, Overrides } from 'ethers'
import { ethers } from 'hardhat'

type TypedContractFactory<ArgsT extends any[], ContractT> = ContractFactory & {
  deploy(...args: ArgsT): Promise<ContractT>
}
type Head<T extends any[]> = Required<T> extends [...infer Head, any] ? Head : any[]

/**
 * The EIP-7997 deterministic deployment factory, and the runtime code EIP-7997 requires at its
 * address. The factory takes the salt followed by the init code, and returns the new address.
 */
export const DETERMINISTIC_DEPLOYMENT_FACTORY = '0x4e59b44847b379578588920cA78FbF26c0B4956C'
const DETERMINISTIC_DEPLOYMENT_FACTORY_CODE =
  '0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3'

export async function deterministicDeployment<ArgsT extends any[], ContractT>(
  contractFactory: TypedContractFactory<ArgsT, ContractT>,
  args: Head<ArgsT>,
  overrides?: Overrides & { salt: BytesLike }
): Promise<ContractT> {
  const [defaultRunner] = await ethers.getSigners()
  const runner = contractFactory.runner ?? defaultRunner
  if (runner?.sendTransaction === undefined) {
    throw new Error('runner does not support sending transactions')
  }
  const provider = runner.provider
  if (!provider) {
    throw new Error('provider not found')
  }

  // On a test network without the factory, install it as if it were a predeploy.
  const factoryCode = await provider.getCode(DETERMINISTIC_DEPLOYMENT_FACTORY)
  if (ethers.dataLength(factoryCode) === 0) {
    if (!('send' in provider)) {
      throw new Error('provider does not support sending JSON-RPC requests')
    }
    await provider.send('hardhat_setCode', [DETERMINISTIC_DEPLOYMENT_FACTORY, DETERMINISTIC_DEPLOYMENT_FACTORY_CODE])
  }

  const { salt, ...deploymentOverrides } = overrides ?? { salt: ethers.ZeroHash }
  const initCode = ethers.concat([contractFactory.bytecode, contractFactory.interface.encodeDeploy(args)])
  const contractAddress = ethers.getCreate2Address(DETERMINISTIC_DEPLOYMENT_FACTORY, salt, ethers.keccak256(initCode))
  const contractCode = await provider.getCode(contractAddress)
  if (ethers.dataLength(contractCode) === 0) {
    const contractDeployment = await runner.sendTransaction({
      to: DETERMINISTIC_DEPLOYMENT_FACTORY,
      data: ethers.concat([salt, initCode]),
      ...deploymentOverrides
    })
    await contractDeployment.wait()
  }

  return new ethers.BaseContract(contractAddress, contractFactory.interface, runner) as ContractT
}
