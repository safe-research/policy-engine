import { DeployFunction } from 'hardhat-deploy/types'
import { promises as fs } from 'node:fs'

// How long a matured configuration change stays applicable for. Seven days by agreement; it is
// independent of the delay and does not track it.
const POLICIES_CONFIG_EXPIRY = process.env.POLICIES_CONFIG_EXPIRY
  ? BigInt(parseInt(process.env.POLICIES_CONFIG_EXPIRY))
  : 604800n

const POLICIES_CONFIG_DELAY = process.env.POLICIES_CONFIG_DELAY
  ? BigInt(parseInt(process.env.POLICIES_CONFIG_DELAY))
  : 3600n
const DEMO = process.env.DEMO ? process.env.DEMO === 'true' : false

// `SafenetPolicy` binds a Consensus deployment and a genesis FROST group key at construction, none
// of which have a sensible default -- getting them wrong produces a policy that can never be
// satisfied. It is therefore deployed only when all five are supplied.
const SAFENET = {
  consensusChainId: process.env.SAFENET_CONSENSUS_CHAIN_ID,
  consensusAddress: process.env.SAFENET_CONSENSUS_ADDRESS,
  initialEpoch: process.env.SAFENET_INITIAL_EPOCH,
  groupKeyX: process.env.SAFENET_GROUP_KEY_X,
  groupKeyY: process.env.SAFENET_GROUP_KEY_Y
}

type Networks = Record<string, Record<string, string>>

const deploy: DeployFunction = async function ({ run, getChainId, getNamedAccounts, deployments, network }) {
  const { deployer } = await getNamedAccounts()
  const chainId = await getChainId()

  let networks: Networks
  try {
    networks = JSON.parse(await fs.readFile('./networks.json', 'utf-8'))
  } catch {
    networks = {}
  }

  // `key` is the entry `networks.json` records the address under. It defaults to the contract name.
  const deployContract = async (contract: string, args: unknown[] = [], key: string = contract) => {
    const { address } = await deployments.deploy(contract, {
      from: deployer,
      args: args,
      log: true,
      deterministicDeployment: true
    })
    networks[chainId] = {
      ...networks[chainId],
      [key]: address
    }

    // Verify contracts
    if (network.name !== 'hardhat' && network.name !== 'localhost' && process.env.ETHERSCAN_API_KEY) {
      try {
        await run('verify:verify', {
          address: address,
          constructorArguments: args
        })
      } catch (error) {
        console.error(`Verification failed for ${contract} at ${address}:`, error)
      }
    }
  }

  const recordNetworks = () => {
    const json = JSON.stringify(networks, null, 2) + '\n'
    return fs.writeFile('./networks.json', json, 'utf-8')
  }

  // Guard. Each delay and expiry pair is a separate deployment at its own CREATE2 address, so it is
  // recorded under its own key, named as in safe-modules-deployments, rather than replacing the
  // guard of an earlier run with a different configuration.
  const guard = DEMO ? 'AppSafePolicyGuard' : 'SafePolicyGuard'
  await deployContract(
    guard,
    [POLICIES_CONFIG_DELAY, POLICIES_CONFIG_EXPIRY],
    `${guard}-delay-${POLICIES_CONFIG_DELAY}-expiry-${POLICIES_CONFIG_EXPIRY}`
  )

  // Policies
  await deployContract('AllowPolicy')
  await deployContract('DenyPolicy')
  await deployContract('OneTimeAllowPolicy')
  await deployContract('AllowedModulePolicy')
  await deployContract('CoSignerPolicy')
  await deployContract('IncreasedThresholdPolicy')
  await deployContract('ERC20ApprovePolicy')
  await deployContract('ERC20TransferPolicy')
  await deployContract('MultiSendPolicy')
  await deployContract('NativeTransferPolicy')

  if (Object.values(SAFENET).every((value) => value !== undefined && value !== '')) {
    await deployContract('SafenetPolicy', [
      BigInt(SAFENET.consensusChainId!),
      SAFENET.consensusAddress!,
      BigInt(SAFENET.initialEpoch!),
      { x: BigInt(SAFENET.groupKeyX!), y: BigInt(SAFENET.groupKeyY!) }
    ])
  } else {
    console.warn('Skipping SafenetPolicy: SAFENET_* environment variables are not set')
  }

  // Record the deployments
  if (network.name !== 'hardhat') {
    await recordNetworks()
  }
}

deploy.tags = ['policies']

export default deploy
