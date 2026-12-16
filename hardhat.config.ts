import '@nomicfoundation/hardhat-ethers'
import '@nomicfoundation/hardhat-toolbox'
import 'dotenv/config'
import 'hardhat-deploy'
import { task } from 'hardhat/config'
import { HardhatUserConfig, HttpNetworkUserConfig } from 'hardhat/types'

const { MNEMONIC, PK, ETHERSCAN_API_KEY, HARDHAT_GAS_REPORTER_ENABLED } = process.env

const DEFAULT_MNEMONIC = 'candy maple cake sugar pudding cream honey rich smooth crumble sweet treat'

const sharedNetworkConfig: HttpNetworkUserConfig = {}
if (PK) {
  sharedNetworkConfig.accounts = [PK]
} else {
  sharedNetworkConfig.accounts = {
    mnemonic: MNEMONIC || DEFAULT_MNEMONIC
  }
}

// The EIP-7997 deterministic deployment factory, which is also the default factory of `hardhat-deploy`.
const DETERMINISTIC_DEPLOYMENT_FACTORY = '0x4e59b44847b379578588920cA78FbF26c0B4956C'
// The `keccak256` of the runtime code that EIP-7997 requires at the factory address:
// 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe03601600081602082378035828234f58015156039578182fd5b8082525050506014600cf3
const DETERMINISTIC_DEPLOYMENT_FACTORY_CODE_HASH = '0x2fa86add0aed31f33a762c9d88e807c475bd51d0f52bd0955754b2608f7e4989'

task('deploy').setAction(async (args, hre, runSuper) => {
  const code = await hre.ethers.provider.getCode(DETERMINISTIC_DEPLOYMENT_FACTORY)
  // `hardhat-deploy` deploys the factory with a keyless (secp256k1-signed) transaction when it is
  // missing. Whoever can forge signatures for its deployer could deploy a different contract at the
  // factory address first, so only allow this on the local Hardhat network, and require the factory
  // to already exist (as a predeploy, for example) everywhere else.
  if (code === '0x' && hre.network.name === 'hardhat') {
    return runSuper(args)
  }
  if (hre.ethers.keccak256(code) !== DETERMINISTIC_DEPLOYMENT_FACTORY_CODE_HASH) {
    throw new Error(
      code === '0x'
        ? `EIP-7997 deterministic deployment factory not found at ${DETERMINISTIC_DEPLOYMENT_FACTORY} on network ${hre.network.name}.`
        : `Unexpected code at the EIP-7997 deterministic deployment factory address ${DETERMINISTIC_DEPLOYMENT_FACTORY} on network ${hre.network.name}.`
    )
  }
  return runSuper(args)
})

const config: HardhatUserConfig = {
  solidity: {
    compilers: [
      {
        version: '0.8.30',
        settings: {
          // Pinned explicitly rather than left to the Hardhat default, so a Hardhat upgrade cannot
          // silently change the deployed bytecode. `cancun` is required by the vendored Safenet
          // libraries, which use `mcopy`; it rules out chains that have not activated Cancun.
          evmVersion: 'cancun',
          optimizer: {
            enabled: true,
            runs: 10_000_000
          },
          viaIR: true
        }
      }
    ],
    overrides: {
      // Safe contracts before 1.5.0 cannot be compiled via IR pipeline
      // because of assembly memory safety issues
      'contracts/test/TestImports.sol': {
        version: '0.8.28',
        settings: {
          evmVersion: 'paris',
          optimizer: {
            enabled: false
          },
          viaIR: false
        }
      },
      '@safe-global/safe-smart-account/contracts/Safe.sol': {
        version: '0.8.28',
        settings: {
          evmVersion: 'paris',
          optimizer: {
            enabled: false
          },
          viaIR: false
        }
      }
    }
  },
  networks: {
    sepolia: {
      ...sharedNetworkConfig,
      url: 'https://sepolia.drpc.org'
    },
    gnosis: {
      ...sharedNetworkConfig,
      url: 'https://gnosis.drpc.org'
    },
    baseSepolia: {
      ...sharedNetworkConfig,
      url: 'https://base-sepolia.drpc.org'
    }
  },
  gasReporter: {
    enabled: HARDHAT_GAS_REPORTER_ENABLED === 'true'
  },
  paths: {
    sources: 'contracts'
  },
  namedAccounts: {
    deployer: 0
  },
  etherscan: {
    apiKey: ETHERSCAN_API_KEY,
    customChains: [
      {
        network: 'Gnosis',
        chainId: 100,
        urls: {
          apiURL: 'https://api.etherscan.io/v2/api',
          browserURL: 'https://gnosisscan.io/'
        }
      },
      {
        network: 'Base Sepolia Testnet',
        chainId: 84532,
        urls: {
          apiURL: 'https://api.etherscan.io/v2/api',
          browserURL: 'https://sepolia.basescan.org/'
        }
      }
    ]
  },
  sourcify: {
    enabled: true
  }
}

export default config
