![Policy Engine](./app/public/policy-engine.svg)

# Safe{Policies}

This sub-package contains an on-chain policy engine for the Safe smart account. It implements a fine-grained and extensible mandatory access control system on transactions.

## Design

The core contract is the `SafePolicyGuard` contract which is both a Safe transaction guard and a module guard. This guard ensures that all executed transactions have an associated policy that they satisfy, regardless of the authorization method. Policy matching and verification are implemented by the `PolicyEngine` abstract contract (which the `SafePolicyGuard` inherits).

### Policy Interface

```solidity
interface IPolicy {
    function checkTransaction(
        address safe,
        address to,
        uint256 value,
        bytes calldata data,
        Operation operation,
        address module,
        bytes calldata context,
        AccessSelector.T access
    ) external returns (bytes4 magicValue);

    function configure(address safe, AccessSelector.T access, bytes memory data) external returns (bool success);
}
```

A policy is a stripped down version of the Safe transaction guard interface, supporting only the pre-transaction checks, as well as only the common transaction data to regular Safe transactions and Safe module transactions. This means that Safe transaction gas refund parameters cannot be checked, and to work around this, we require that `gasPrice == 0` in the Safe guard to ensure that there is no gas refund payment. With `gasPrice == 0` the Safe skips its payment step entirely, so `baseGas`, `gasToken` and `refundReceiver` cannot move value and need no policy check. A consequence of the reduced parameter set is that a policy cannot reconstruct the exact Safe transaction hash, so policies cannot bind to it.

The policy is **not** a `view` method and is allowed to make state changes, enabling stateful policies (for example, accounting or rate-limiting). Policy *checks* are **pre-execution only** — a policy is never re-invoked afterwards — so any state a policy writes during the check is committed with the transaction. Keeping that state consistent with the execution outcome therefore requires that a failed execution reverts the whole transaction, which the guard enforces on both authorization paths:

* **Transaction path:** `safeTxGas == 0` is required. A non-zero `safeTxGas` lets a Safe transaction whose inner call fails complete without reverting, which would leave a policy's staged state committed against a failed action.
* **Module path:** there is no `safeTxGas` equivalent — `execTransactionFromModule` returns `false` instead of reverting — so `checkAfterModuleExecution` reverts when execution failed. `checkAfterExecution` does the same on the transaction path. That hook still runs on a successful transaction; what it cannot observe while `safeTxGas` and `gasPrice` are zero is a *failure*, because the Safe reverts before calling it. It exists so atomicity is enforced locally rather than assumed of the Safe version in use.

Without the module-path check, an attacker able to trigger a module could exhaust a stateful policy's budget with calls engineered to fail, moving no funds.

For any transaction executed by a Safe (be it a regular transaction or a module transaction), a policy MUST be configured, and the `checkTransaction` function MUST return the 4-byte magic value (equal to `IPolicy.checkTransaction.selector`).

#### Security model for stateful checks

Because `checkTransaction` may mutate state, the guard invokes policies with a `CALL` rather than a `STATICCALL`. To preserve the system's safety, the `SafePolicyGuard` keeps a reentrancy gate around each top-level check: while a check is in progress a policy cannot start a new top-level check — and since the Safe invokes the guard on every execution, it therefore cannot re-enter the Safe to run another guarded transaction mid-check. The engine's `checkTransaction` is also reachable only during a top-level check and only for the Safe being checked. This confines any recursive check (including `MultiSendPolicy`'s per-sub-transaction recursion, which targets the same Safe) to that Safe, so a malicious or buggy policy configured on one Safe **cannot** reach, mutate, or consume another Safe's policy state — this cross-Safe guarantee is enforced by the `safe == $checkingSafe` check and is covered by an end-to-end test. (Direct calls to the configuration functions are not blocked by this gate; they stay safe because their state is keyed by `msg.sender`.)

Within a *single* Safe, however, a policy can trigger checks of that same Safe's other policies — this is exactly the mechanism `MultiSendPolicy` relies on. That surface is therefore bounded to the Safe's own configured (and, per the trust model, audited) policy set: a policy a Safe installs can drive that Safe's other policies, but nothing on any other Safe. Policies must key their state by `(msg.sender, safe)` per the `IPolicy.checkTransaction` security contract so they cannot be driven from an unexpected namespace.

#### Trusting the check inputs

Two of the arguments a policy receives have very different trust levels, and conflating them is a privilege-escalation bug:

* **`module`** is supplied by the engine from the guard entry point — `address(0)` for an owner transaction, otherwise the module that authorized it. It is held in engine state rather than passed through the recursive entry point, so a policy driving a recursive check cannot forge it. This is the *only* trustworthy indicator of the authorization path.
* **`context`** is caller-supplied and **untrusted on every path**. On the transaction path it is carried in the tail of the Safe `signatures` bytes, which the Safe transaction hash does not cover and whose trailing bytes Safe ignores — so *any* executor, including a relayer that signed nothing, chooses it freely. On the module path it is always empty.

A policy must therefore treat `context` only as self-authenticating material — a signature over a hash the policy recomputes, say — and never as an identity or authorization claim. `AllowedModulePolicy` reads `module`, not `context`, for exactly this reason.

Context is carried using the [`SignatureExtension`](./contracts/libraries/SignatureExtension.sol) envelope, `[payload][uint256 payloadLength][bytes32 typeHash]`. The type hash is the terminal word rather than a length, so unrelated trailing data — an EIP-1271 contract signature, for instance — is not mistaken for context. Signatures carrying no envelope are not an error; a blob that claims the type but is malformed is, and denies the transaction.

Policy authors MUST uphold the following to keep those guarantees:

* Prefer no external calls. If reading external state, use a `STATICCALL` (e.g. a `view` helper such as OpenZeppelin's `SignatureChecker`) so the callee cannot reenter.
* Never make a state-mutating external call to an untrusted address during a check.
* Write only to storage namespaced by `(policyGuard, safe)`.
* Authorize on `to` and `data`, not on `access`. When a policy is reached through a fallback, `access` is the fallback key — target `address(0)` and selector `0x00000000` — not the transaction's real target and selector.
* Follow checks-effects-interactions and bound gas and storage growth.

#### Accepted limitations

These are known and deliberate. All of them fail closed — they deny or revert rather than letting something through — but they shape what is expressible:

* **A transaction carrying 1–3 bytes of calldata is always rejected** with `InvalidSelector`, because no function selector can be decoded from it. Empty calldata is fine and decodes to the zero selector.
* **The fallback key is indistinguishable from a real access selector for `address(0)`.** `create(address(0), bytes4(0), operation)` and `createFallback(operation)` are the same value, so a plain value transfer to `address(0)` resolves to the catch-all policy. A fallback policy therefore also authorizes burning value to the zero address.
* **`MultiSendPolicy` pairs contexts with sub-transactions positionally** and yields an empty context once the supplied list is exhausted. A batch cannot give context to only its last sub-transaction without padding the earlier ones.
* **A batch cannot repeat an identical signature-checked sub-transaction.** `MultiSendPolicy` checks every occurrence separately, and each derives the same hash, so one signature would otherwise authorize all of them. `CoSignerPolicy`, `IncreasedThresholdPolicy` and `SafenetPolicy` therefore spend what they verify. Repeat the action by varying it, or by splitting it across nonces.

#### Where the check and the execution can diverge

A policy decides on the transaction tuple the guard hands it. In the cases below the action that actually executes can differ from that tuple, or run against Safe state the policy never saw. Unlike the limitations above these do not necessarily fail closed, so policy authors have to account for them:

* **A `DELEGATECALL` runs with a `msg.value` no policy can see.** `Safe.execTransaction` is `payable`, the attached ETH is not covered by the transaction hash the owners signed, and `delegatecall` takes no value argument — it inherits the caller frame's `msg.value`. Any executor can therefore attach ETH to an otherwise untouched owner-signed transaction, and the delegated code observes it. The `value` given to policies is the *declared* Safe transaction value only; for `DELEGATECALL` it says nothing about what the delegated code sees.
* **A token that reports failure by returning `false` still counts as a success.** The after-execution hooks receive only Safe's success flag, which records whether the low-level call reverted, not what it returned. A non-compliant ERC-20 that returns `false` without reverting is therefore indistinguishable from one that transferred, so a stateful policy's pre-check writes stay committed although nothing moved — spending a one-time grant, for instance. Route such tokens through an adapter that reverts on `false`.
* **A target's fallback function serves calls its selector never named.** Policies are keyed by selector, but a contract with a fallback — WETH's `deposit()` being the canonical case — runs it for any calldata it does not recognise. Such a call resolves to the catch-all fallback policy rather than the strict per-selector one, which also defeats an explicit `DenyPolicy` on that selector. A target-and-operation wildcard tier between the exact key and the catch-all is the intended fix; until then, a fallback policy on a Safe holding such targets authorizes those fallback dispatches too.
* **Selector `0x00000000` is not an empty-calldata marker.** Empty calldata and calldata starting with four zero bytes both decode to it, so they resolve to the same key. A policy meant to allow only plain transfers must check `data.length == 0`, as `NativeTransferPolicy` does. `AllowPolicy` and `OneTimeAllowPolicy` do not, so on that key they also authorize a call that runs the target's fallback or a function whose selector is zero.
* **A batch is checked against the Safe's state from before it runs.** `MultiSendPolicy` checks every sub-transaction before any of them executes, so a policy that reads Safe state sees it as it was before the batch, not as earlier sub-transactions leave it. With `IncreasedThresholdPolicy`, a batch that raises the threshold and then makes a gated transfer has the transfer checked against the old threshold, so it executes with fewer signatures than the policy would ask for once the batch has run. Removing an owner earlier in the batch has the same effect: that owner's signature still counts. Change the threshold and owners in a transaction of their own.

#### Security of `SafenetPolicy`

`SafenetPolicy` and the vendored Safenet libraries it uses ([`FROST`](./contracts/libraries/FROST.sol), [`Secp256k1`](./contracts/libraries/Secp256k1.sol)) verify FROST(secp256k1, SHA-256) threshold signatures, so all of the policy's security rests on the secp256k1 elliptic curve. 256-bit elliptic-curve cryptography, secp256k1 included, is no longer considered secure. An attacker who can break it can derive a Safenet group's secret key from its public key and forge an attestation for any transaction.

### Policies

| Policy | Enforces |
| --- | --- |
| [`AllowPolicy`](./contracts/policies/AllowPolicy.sol) | Permits the access selector unconditionally. |
| [`DenyPolicy`](./contracts/policies/DenyPolicy.sol) | Refuses the access selector unconditionally. |
| [`OneTimeAllowPolicy`](./contracts/policies/OneTimeAllowPolicy.sol) | Permits the access selector once, then denies until reconfigured. |
| [`AllowedModulePolicy`](./contracts/policies/AllowedModulePolicy.sol) | Restricts the authorizing module to an allowlist. |
| [`NativeTransferPolicy`](./contracts/policies/NativeTransferPolicy.sol) | Permits plain native transfers and nothing else: a `CALL` with non-zero value and no calldata. |
| [`ERC20TransferPolicy`](./contracts/policies/ERC20TransferPolicy.sol) | Restricts ERC-20 transfer recipients to an allowlist, open-ended or single-use. |
| [`ERC20ApprovePolicy`](./contracts/policies/ERC20ApprovePolicy.sol) | Restricts ERC-20 approval spenders to an allowlist, open-ended or single-use. Revoking an allowance is always permitted. |
| [`MultiSendPolicy`](./contracts/policies/MultiSendPolicy.sol) | Applies the Safe's policies to each sub-transaction of a `multiSend` batch. |
| [`CoSignerPolicy`](./contracts/policies/CoSignerPolicy.sol) | Requires a co-signature over the transaction from an EIP-1271 contract co-signer, spent on use. Transaction path only. |
| [`IncreasedThresholdPolicy`](./contracts/policies/IncreasedThresholdPolicy.sol) | Requires more owner signatures than the Safe's threshold, spent on use. Transaction path only. |
| [`SafenetPolicy`](./contracts/policies/SafenetPolicy.sol) | Requires a [Safenet](https://github.com/safe-research/safenet) FROST threshold-signature attestation. Transaction path only. **Not secure on its own**: it relies on secp256k1, which is no longer considered secure. See [Security of `SafenetPolicy`](#security-of-safenetpolicy). |
| [`AllOfPolicy`](./contracts/policies/AllOfPolicy.sol) | Requires every one of a list of child policies, configured per access selector, to allow the transaction. Bound to one policy guard. |

Allowlist and grant state is namespaced by `(policy guard, safe)`, so a policy contract is shared across Safes without them interfering. Single-use grants are spent during the pre-execution check, which is why the guard's atomicity requirements (`safeTxGas == 0`, and the after-execution hooks) matter: a failed execution rolls the spend back with it.

`AllOfPolicy` combines policies with AND semantics, for example to require a co-signature on top of an `ERC20TransferPolicy`. Its configuration data is `abi.encode(address[] policies, bytes[] configurations)`: the children, in strictly ascending address order, and each child's own configuration, which is forwarded to it. Whether a configuration clears a child's earlier state is up to the child, as when it is configured directly: `ERC20TransferPolicy`, for example, only writes the recipients it is given. Its context is empty, giving every child an empty context (as on the module path), or `abi.encode(bytes[] contexts)` with one entry per child, in the same order. Children see the combiner as their policy guard, so each instance accepts calls from one guard only (its constructor argument); otherwise anyone could configure or spend the children's state through it. One instance is deployed per guard. Do not use `MultiSendPolicy` as a child: configure it on the `multiSend` key directly, and each sub-transaction is then checked against its own combined entry.

`CoSignerPolicy` takes the co-signature from the policy context and checks it against the Safe transaction hash of the checked call, rebuilt with every gas and refund field zero. Under `MultiSendPolicy` that is each sub-transaction's own hash at the batch's nonce, not the hash of the batch. The co-signer must be a contract, such as a leanSPHINCS signer or a Safe whose owners use a post-quantum signature scheme. It is checked through ERC-1271 only, with the context passed as the signature. There is no ECDSA path, because secp256k1 is no longer considered secure: an EOA can be configured as the co-signer, but every transaction on that access selector then fails with `Unauthorized()`. Safe's owner signature encodings (`eth_sign`, approved hash, contract signature) are not accepted either and fail with the same error as a wrong signer.

### Access Selectors

The policy to enforce is chosen based on an _access selectors_. These are similar to [external function pointers](https://docs.soliditylang.org/en/latest/types.html#function-types) with a slightly different representation, and also encoding the Safe `operation` kind (`CALL` or `DELEGATECALL`). The layout of an access selector in an EVM word is:

```
      | 00000000001111111111222222222233
 byte | 01234567890123456789012345678901
------+----------------------------------
 data | sssso       tttttttttttttttttttt
```

* `ssss`: the 4 byte function selector
* `o`: the operation flag, 0 for `CALL` and 1 for `DELEGATECALL` (just like the function parameter for Safe transactions).
* `tttttttttttttttttttt`: the address of the contract being (delegate-)called

Some examples of the access selector for various Safe operations:

* `0xa9059cbb00000000000000005afe3855358e112b5647b952709e6165e1c1eeee`: Calling `transfer` on the Safe token
* `0x8d80ff0a01000000000000009641d764fc13c8b624c04430c7356c1c7c8102e2`: Delegatecalling `multiSend` on the Safe multi-send contract
* `0x000000000000000000000000d8da6bf26964af9d7eed9e03e53415d37aa96045`: Transferring Eth to Vitalik

The encoding was designed this way for both efficiency, and ease of parsing. Specifically, encoding just requires no shifting for either the selector or the target address, and they can just be bitwise-or-ed together. Additionally, reading the selector and address from the value just requires masking. Parsing these 32-byte values is also visually easy, with the selector being at the start, and the address being at the end.

Additionally, there are two _special_ access selectors that are used as fallback policies, in case there was no exact match:

* `0x0000000000000000000000000000000000000000000000000000000000000000`: Fallback policy for `CALL` transactions
* `0x0000000001000000000000000000000000000000000000000000000000000000`: Fallback policy for `DELEGATECALL` transactions

### Policy Engine

The core contract for access control for Safe transactions. Some opinionated design choices were made with how access control is enforced:

* Mandatory access control; all transactions are enforced by a **single** policy associated with an access selector, instead of cascading policies; this was mainly done to keep things simple (for example, what happens if the order of policies has an affect on whether or not the transaction is accepted? How do you configure this order? etc.). We believe the policy interface is general enough that it would be possible to configure cascading policies if needed
* All transactions are enforced equally regardless of authorization mechanism; this means that a module does not have special permissions compared to a regular transaction signed by users. This ensures that, regardless of the Safe setup, policies will always be respected, thus reducing the attack surface that can be leveraged by sophisticated threat actors (for example social engineering of allowance module signers instead of the Safe signers themselves)
* Transactions are denied by default; this requires that policies be created for allowed transactions instead of selectively disallowing transactions. While this adds UX friction at setup time, it makes the system as a whole more secure and easy to reason about
* Fallback policy; this allows use-cases of the kind "allow these transactions, and defer to an off-chain co-signer for all other transactions"

Setting an exact entry's policy to `address(0)` removes the entry. It does not deny matching calls: they resolve through the operation fallback again. To deny them whatever the fallback allows, configure [`DenyPolicy`](./contracts/policies/DenyPolicy.sol) on the exact entry.

### Safe Policy Guard

A Safe transaction and module guard implementation that checks Safe transactions with the policy engine.

## Prior Art

In principle, this provides similar features to what a Zodiac `Roles` modifier as a guard would. The main difference is that instead of having the roles modifier allow customisation with a DSL, `IPolicy` contracts implement the customization. The rationale here is that:

1. It makes the core contracts much simpler and easier to formally verify
2. Individual policies can be complicated, and as a general rule `Roles` configurations aren't audited which is a potential security risk
3. Policy implementations can be independently audited and formally verified

## Setup with Safe

> [!IMPORTANT]
> The `SafePolicyGuard` must be installed as **both** the transaction guard and the module guard. Installing only one leaves a complete bypass of the policy system, and the guard cannot detect or prevent this itself.

Safe keeps the two guards in separate storage slots, set by two separate calls:

- `setGuard(policyGuard)` — checks owner transactions (`execTransaction`).
- `setModuleGuard(policyGuard)` — checks module transactions (`execTransactionFromModule` and `execTransactionFromModuleReturnData`).

With only the transaction guard installed, **any enabled module executes with no policy enforcement at all** — including calling `setGuard(address(0))` to remove the guard outright, with none of the configuration delay. The reverse holds too: with only the module guard installed, owner transactions are unchecked.

So the hardening sequence is:

1. Configure the intended policies with `configureImmediately(...)`, while no guard is installed.
2. Install **both** guards, ideally atomically via MultiSend so there is no window with only one active.

Two things to check when hardening an existing Safe:

- **Modules enabled before hardening are unconstrained until the module guard is set.** Enumerate them first; `enableModule` afterwards requires a configured policy, but existing modules do not.
- `configureImmediately` is rejected once either guard points at the policy guard, so all configuration after this point goes through the delay. Bootstrap fully before installing the guards.

## Guard Removal

To remove a guard, instead of baking in the delay mechanism within the guard contract, we use the delay mechanism which is already present for any policy to get activated. To remove a guard:
- We `requestConfiguration(...)` with the `configureRoot` as the data with [AllowPolicy](./contracts/policies/AllowPolicy.sol) and selector as `setGuard(...)`, target as Safe itself, and operation as `CALL`
- Once the delay is over, we apply the policy using `applyConfiguration(...)` in a transaction of its own.
- In a later transaction, we remove the guard with `setGuard(address(0))`.

The last two steps cannot share a batch under [MultiSendPolicy](./contracts/policies/MultiSendPolicy.sol): it checks every sub-transaction before any of them runs, so `setGuard` is checked against the configuration from before `applyConfiguration` and is denied unless an existing policy already allows it.

Removing the module guard works the same way, with `setModuleGuard(...)` as the selector. Remove **both** if the intent is to uninstall the policy engine; removing only one leaves the Safe partly guarded rather than unguarded. Both policies can be applied together. With `multiSend` under `MultiSendPolicy`, the later transaction can then call `setGuard(address(0))` and `setModuleGuard(address(0))` in one batch.

Note: If the Safe reactivates the guard, this policy should be removed. This needs `configureImmediately(...)` while no guard is installed — once either guard is set, `configureImmediately` reverts `GuardAlreadyEnabled` and the delay applies.

## PQ Co-signing

The owners' ECDSA signatures rely on secp256k1, which is no longer considered secure. A Safe can keep its ECDSA owners and also require a co-signature from a post-quantum (PQ) signer on every transaction, with [`CoSignerPolicy`](./contracts/policies/CoSignerPolicy.sol). The co-signer is an EIP-1271 contract, such as a leanSPHINCS signer or a 1-of-n Safe of them.

### PQ-ready configuration

- **Every access selector needs the co-signer.** Configure `CoSignerPolicy` on both operation fallback keys (`CALL` and `DELEGATECALL`). Where an explicit key has a policy of its own, configure an [`AllOfPolicy`](./contracts/policies/AllOfPolicy.sol) with `CoSignerPolicy` and that policy instead. A key without the co-signer is a bypass: the contracts do not enforce this, so configuration tooling must check it.
- **`multiSend` batches.** Without an explicit `multiSend` key, a batch is a `DELEGATECALL` covered as a whole by its fallback key, with one co-signature. With plain `MultiSendPolicy` on the `multiSend` key, each sub-transaction is checked against its own key, and needs its own co-signature. `SafenetPolicy` attests once per nonce, so with Safenet, leave batches to the fallback key.
- **Modules.** Module transactions carry no context, so `CoSignerPolicy` rejects them. To let a module through, give the keys it needs [`AllowedModulePolicy`](./contracts/policies/AllowedModulePolicy.sol) (which denies owner transactions), and only for a module whose own authorization is PQ-safe: the 4337 module, for example, only once every owner is a PQ signer.

[`test/examples/pqReadySafe.spec.ts`](./test/examples/pqReadySafe.spec.ts) is a worked example with a co-signer Safe of leanSPHINCS signers. [`test/examples/pqSafenetSafe.spec.ts`](./test/examples/pqSafenetSafe.spec.ts) combines a leanSPHINCS co-signer with `SafenetPolicy` through `AllOfPolicy`, on both fallback keys. `SafenetPolicy` is not secure on its own (see [Security of `SafenetPolicy`](#security-of-safenetpolicy)); the co-signer is what keeps out an attacker who can forge its attestations.

### PQ co-signing and configuration changes

Configuration changes are not co-signed: `requestConfiguration`, `applyConfiguration` and `invalidateRoot` are authorized by the ECDSA owners alone, behind the guard's `DELAY`. An attacker who can forge a threshold of owners can request a configuration without the co-signer and apply it once the delay has passed. `invalidateRoot` alone does not stop this, because the attacker can request the root again as fast as the owners invalidate it.

The delay is time to respond. During it, the owners must, with co-signed transactions, either:

- rotate every owner to a PQ signer, so the attacker can no longer request roots, and then invalidate the malicious root; or
- move the funds to a fresh Safe.

A Safe **must** have a policy that allows one of these with a co-signature, as a way to break the deadlock against an attacker who can forge the ECDSA owners. Without one, the owners and the attacker can only keep invalidating and requesting the root, for as long as the Safe exists.

The guard's `DELAY` must be long enough to spot a request and execute the co-signed response, so monitor `requestConfiguration` events. Safes that cannot commit to monitoring should use a guard deployed with a long delay.

## Deployment note

Contracts compile for the **Cancun** EVM. `SafenetPolicy` depends on the vendored Safenet crypto libraries, which use `mcopy`, so chains that have not activated Cancun are not deployment targets. `SafenetPolicy` relies on secp256k1, which is no longer considered secure: see [Security of `SafenetPolicy`](#security-of-safenetpolicy).

Every change to the guard changes its bytecode and therefore its CREATE2 address. Existing deployments must be redeployed and Safes re-pointed at the new address; a Safe keeps referencing whichever address it was given.

## Testing

Run the test suite:
```bash
npm test
```

Run gas benchmarks:
```bash
npm run test:bench
```

## Deployment

Deploy contracts:
```bash
npm run deploy -- <network>
```

The contracts are deployed with `CREATE2` through the [EIP-7997](https://eips.ethereum.org/EIPS/eip-7997) deterministic deployment factory at `0x4e59b44847b379578588920cA78FbF26c0B4956C`, so that they have the same addresses on all networks.

The deployment fails on networks where the factory doesn't exist, or where the code at its address isn't the runtime code required by EIP-7997. The factory's keyless deployment transaction (see <https://github.com/Arachnid/deterministic-deployment-proxy>) is signed with secp256k1, so anyone able to forge secp256k1 signatures could deploy a different contract at the factory address first. Only deploy to networks where the factory is a predeploy or is already deployed.

Note: Ensure proper configuration of delay parameters based on your security requirements. 

### `AppSafePolicyGuard` is for the demo only

`SafePolicyGuard` is the guard intended for use. Setting the `DEMO` flag deploys `AppSafePolicyGuard`
in its place — a subclass that exists so the Safe App demo can read configurations from the contract
instead of running an indexer. To do that it widens `_allowedCalls` and overrides the configuration
entry points.

It is recorded in `networks.json` on mainnets as well as testnets, but **those deployments are
demonstrations and must not be used in production.** It lives under `contracts/test/`, carries no
tests, and is outside the [audited surface](#audits).

## Audits

The contracts have had three audits, two by Certora and one by ack3. [audits/audit.md](./audits/audit.md)
has the scope, commits and findings of each.

- [Policy engine core](./audits/audit.md#audit-1), Certora, August 2026
- [Policies](./audits/audit.md#audit-2), Certora, September 2026
- [Core, policies and vendored Safenet libraries](./audits/audit.md#audit-3), ack3, September 2026, fixes
  reviewed in November 2026

No audit covered `OneTimeAllowPolicy`, `AllOfPolicy`, anything under `contracts/test/`, or the Safe App in `app/`.
