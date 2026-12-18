// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity ^0.8.30;

import {IERC1271} from "@openzeppelin/contracts/interfaces/IERC1271.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

/**
 * @title Test ERC-1271 Signer
 * @dev A contract signer for tests, standing in for a post-quantum EIP-1271 signer such as a
 *      leanSPHINCS signer. A signature is a 65-byte ECDSA signature over the hash by {SIGNER},
 *      followed by any number of padding bytes, so tests can produce valid signatures of any length
 *      of at least 65 bytes (a leanSPHINCS signature is 5646 bytes). This is not secure and is
 *      written for testing only.
 */
contract TestERC1271Signer is IERC1271 {
    /**
     * @notice The EOA whose ECDSA signature this contract accepts.
     */
    address public immutable SIGNER;

    /**
     * @param signer The EOA whose ECDSA signature this contract accepts.
     */
    constructor(address signer) {
        SIGNER = signer;
    }

    /**
     * @inheritdoc IERC1271
     */
    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4 magicValue) {
        if (signature.length >= 65) {
            (address recovered, ECDSA.RecoverError error, ) = ECDSA.tryRecover(hash, signature[:65]);
            if (error == ECDSA.RecoverError.NoError && recovered == SIGNER) {
                return IERC1271.isValidSignature.selector;
            }
        }
        return 0xffffffff;
    }
}
