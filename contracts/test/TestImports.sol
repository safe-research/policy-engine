// SPDX-License-Identifier: LGPL-3.0
// Pinned to the version the `hardhat.config.ts` override compiles this file with: the Safe
// contracts it pulls in are built without the IR pipeline, separately from this package's sources.
// solhint-disable-next-line compiler-version
pragma solidity 0.8.28;

/* solhint-disable no-unused-import */
import {SafeProxyFactory} from "@safe-global/safe-smart-account/contracts/proxies/SafeProxyFactory.sol";
import {Safe} from "@safe-global/safe-smart-account/contracts/Safe.sol";

// This file here just imports contracts we use in tests, so
// hardhat compiles them and creates Typechain types for them.
/* solhint-disable-next-line no-empty-blocks */
contract TestImports {}

// TODO: The contracts below are from Safe v1.6.0, which is neither released nor audited yet. Tests deploy them from the
// bytecode in `test/deploy/safe-1.6.0-pre/`, and these interfaces give them Typechain types. Once
// v1.6.0 is released, import the contracts from `@safe-global/safe-smart-account` instead, and
// delete these interfaces and the bytecode.

/**
 * @title Safe v1.6.0 leanSPHINCS Signer
 * @dev Interface of `LeanSphincsSigner`, an EIP-1271 signer backed by the leanSPHINCS verifier. It
 *      verifies a signature over the hash followed by {MESSAGE_SUFFIX}.
 */
interface ILeanSphincsSigner {
    /**
     * @notice The suffix appended to the 32-byte hash to form the 36-byte signed message.
     */
    function MESSAGE_SUFFIX() external view returns (bytes4); // solhint-disable-line func-name-mixedcase

    /**
     * @notice The leanSPHINCS verifier.
     */
    function VERIFIER() external view returns (address); // solhint-disable-line func-name-mixedcase

    /**
     * @notice EIP-1271 signature validation.
     * @param hash The signed hash.
     * @param signature The leanSPHINCS signature.
     * @return magicValue `0x1626ba7e` if the signature is valid.
     */
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4 magicValue);
}

/**
 * @title Safe v1.6.0 leanSPHINCS Signer Factory
 * @dev Interface of `LeanSphincsSignerFactory`, which deploys one {ILeanSphincsSigner} per public key
 *      with `CREATE2`.
 */
interface ILeanSphincsSignerFactory {
    /**
     * @notice The leanSPHINCS verifier of the signers.
     */
    function VERIFIER() external view returns (address); // solhint-disable-line func-name-mixedcase

    /**
     * @notice Returns the address of the signer of a public key, whether or not it is already created.
     * @param pubkeySeed The first half of the public key, `PK.seed`.
     * @param pubkeyRoot The second half of the public key, `PK.root`.
     * @return signer The address of the signer.
     */
    function getSigner(bytes18 pubkeySeed, bytes18 pubkeyRoot) external view returns (address signer);

    /**
     * @notice Creates the signer of a public key, unless it is already created.
     * @param pubkeySeed The first half of the public key, `PK.seed`.
     * @param pubkeyRoot The second half of the public key, `PK.root`.
     * @return signer The address of the signer.
     */
    function createSigner(bytes18 pubkeySeed, bytes18 pubkeyRoot) external returns (address signer);
}

/**
 * @title Safe v1.6.0 Minimal Fallback Handler
 * @dev Interface of `MinimalFallbackHandler`, the parts the tests use. Unlike the
 *      `CompatibilityFallbackHandler`, it does not accept off-chain owner signatures for EIP-1271:
 *      only messages signed on-chain, with `SignMessageLib`, are valid.
 */
interface IMinimalFallbackHandler {
    /**
     * @notice EIP-1271 signature validation, called on the Safe.
     * @param dataHash The signed hash.
     * @param signature Must be empty: the hash must have been signed on-chain.
     * @return magicValue `0x1626ba7e` if the hash was signed on-chain.
     */
    function isValidSignature(bytes32 dataHash, bytes calldata signature) external view returns (bytes4 magicValue);
}
