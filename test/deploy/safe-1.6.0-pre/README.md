# Safe v1.6.0 pre-release bytecode

**Not released and not audited. For tests only.**

Creation bytecode of the Safe v1.6.0 contracts used by the post-quantum example
([`test/examples/pqReadySafe.spec.ts`](../../examples/pqReadySafe.spec.ts)). v1.6.0 is not released yet, so the
contracts are not in the `@safe-global/safe-smart-account` package. Their interfaces are declared in
[`contracts/test/TestImports.sol`](../../../contracts/test/TestImports.sol) for Typechain.

Built from [`safe-fndn/safe-smart-account`](https://github.com/safe-fndn/safe-smart-account) at
`77619c1a76d69e1b209b9c4f05feaebeb9ce8d3c` (branch `nlordell/dev-1.6.0`) with that repository's own
`npx hardhat compile`, which compiles the vendored verifier separately (solc 0.8.39, `viaIR`, `cancun`):

| File                            | Source                                                              |
| ------------------------------- | ------------------------------------------------------------------- |
| `LeanSphincs.json`              | `vendor/lean-sphincs/src/LeanSphincs.sol`, the leanSPHINCS verifier |
| `LeanSphincsSignerFactory.json` | `contracts/signers/LeanSphincsSignerFactory.sol`                    |
| `MinimalFallbackHandler.json`   | `contracts/handler/MinimalFallbackHandler.sol`                      |

Once v1.6.0 is released, delete this directory and the interfaces, and use the package's artifacts.
