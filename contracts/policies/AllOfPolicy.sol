// SPDX-License-Identifier: LGPL-3.0-only
pragma solidity =0.8.30;

import {IPolicy, Operation} from "../interfaces/IPolicy.sol";
import {AccessSelector} from "../libraries/AccessSelector.sol";

/**
 * @title All-Of Policy
 * @dev Allow a transaction only if every one of a list of child policies allows it. The list is
 *      configured for each Safe and access selector, so one instance per policy guard covers every
 *      combination. Children are listed, and checked, in strictly ascending address order, which
 *      also rules out duplicates.
 * @dev Bound to a single policy guard, {GUARD}: otherwise anyone could set any Safe's configuration
 *      in its children. Another combiner therefore cannot be a child, as it would not be called by
 *      its guard.
 * @dev The context is empty or `abi.encode(bytes[] contexts)`, with one entry per child, passed to
 *      it byte for byte. An empty context gives every child an empty context, as on the module path.
 *      The context is untrusted: each child authenticates its own entry.
 * @dev The configuration data is `abi.encode(address[] policies, bytes[] configurations)`. It
 *      replaces the child list, and every listed child is configured again with its configuration.
 *      Whether that clears the child's earlier state is up to the child, as when it is configured
 *      directly: `ERC20TransferPolicy`, for example, only writes the recipients it is given. A child
 *      dropped from the list keeps its state, but is no longer checked.
 * @dev Do not use `MultiSendPolicy` as a child: it checks sub-transactions through its caller, which
 *      must be the policy engine, so it fails under a combiner. Configure it directly on the
 *      `multiSend` key instead.
 * @dev Children that spend state (such as `CoSignerPolicy`) are not rolled back here when a later
 *      child rejects: the rejection reverts the whole Safe transaction, which rolls them back.
 */
contract AllOfPolicy is IPolicy {
    /**
     * @notice The policy guard this combiner is bound to.
     */
    address public immutable GUARD;

    /**
     * @dev The child policies for each Safe and access selector, in ascending address order. Not keyed
     *      by `msg.sender` like other policies: only {GUARD} can configure this contract.
     */
    // solhint-disable-next-line private-vars-leading-underscore
    mapping(address safe => mapping(AccessSelector.T access => address[] children)) private $children;

    /**
     * @notice Error indicating the caller is not the guard.
     */
    error OnlyGuard();

    /**
     * @notice Error indicating an invalid configuration: the guard is zero, the children are empty,
     *         are not contracts in strictly ascending address order or include this contract or the
     *         guard, the number of configurations does not match the number of children, a
     *         child rejected its configuration, or no children are configured for the Safe and
     *         access selector being checked.
     */
    error InvalidConfiguration();

    /**
     * @notice Error indicating the context is not empty and does not hold one entry per child.
     */
    error InvalidContext();

    /**
     * @notice Error indicating a child denied the transaction.
     * @param child The child.
     * @param reason The child's revert data, or empty if it returned the wrong magic value.
     */
    error ChildDenied(address child, bytes reason);

    /**
     * @param guard The policy guard to bind to.
     */
    constructor(address guard) {
        require(guard != address(0), InvalidConfiguration());
        GUARD = guard;
    }

    /**
     * @dev Restrict a function to the guard.
     */
    modifier onlyGuard() {
        require(msg.sender == GUARD, OnlyGuard());
        _;
    }

    /**
     * @inheritdoc IPolicy
     */
    function checkTransaction(
        address safe,
        address to,
        uint256 value,
        bytes calldata data,
        Operation operation,
        address module,
        bytes calldata context,
        AccessSelector.T access
    ) external override onlyGuard returns (bytes4 magicValue) {
        address[] memory children = $children[safe][access];
        uint256 count = children.length;
        require(count != 0, InvalidConfiguration());

        bytes[] memory contexts;
        if (context.length == 0) {
            contexts = new bytes[](count);
        } else {
            contexts = abi.decode(context, (bytes[]));
            require(contexts.length == count, InvalidContext());
        }

        for (uint256 i = 0; i < count; i++) {
            address child = children[i];
            try IPolicy(child).checkTransaction(safe, to, value, data, operation, module, contexts[i], access) returns (
                bytes4 childMagicValue
            ) {
                require(childMagicValue == IPolicy.checkTransaction.selector, ChildDenied(child, ""));
            } catch (bytes memory reason) {
                revert ChildDenied(child, reason);
            }
        }

        return IPolicy.checkTransaction.selector;
    }

    /**
     * @inheritdoc IPolicy
     * @dev `data` is `abi.encode(address[] policies, bytes[] configurations)`, one configuration per
     *      policy. The policies must be in strictly ascending address order.
     */
    function configure(
        address safe,
        AccessSelector.T access,
        bytes memory data
    ) external override onlyGuard returns (bool success) {
        (address[] memory children, bytes[] memory configurations) = abi.decode(data, (address[], bytes[]));
        uint256 count = children.length;
        require(count != 0, InvalidConfiguration());
        require(configurations.length == count, InvalidConfiguration());
        address previous = address(0);
        for (uint256 i = 0; i < count; i++) {
            address child = children[i];
            require(
                child > previous && child != address(this) && child != GUARD && child.code.length != 0,
                InvalidConfiguration()
            );
            previous = child;
        }

        $children[safe][access] = children;

        for (uint256 i = 0; i < count; i++) {
            address child = children[i];
            require(IPolicy(child).configure(safe, access, configurations[i]), InvalidConfiguration());
        }

        return true;
    }

    /**
     * @notice The child policies for a Safe and access selector, in the order they are checked.
     * @param safe The address of the Safe.
     * @param access The access selector.
     * @return children The children, empty if none are configured.
     */
    function getPolicies(address safe, AccessSelector.T access) external view returns (address[] memory children) {
        children = $children[safe][access];
    }
}
