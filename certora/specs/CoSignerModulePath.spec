// CoSignerModulePath.spec: R-COS-6, that through the guard a module transaction is never authorized by CoSignerPolicy:
// the guard records its `module` argument (SafePolicyGuard.sol:255), the engine forwards it (PolicyEngine.sol:200) and
// the policy rejects any non-zero module (CoSignerPolicy.sol:62). Scene: the guard harness, the real CoSignerPolicy and
// Safe v1.5.0 itself through RealSafeHarness, entering at checkModuleTransaction. Conf: CoSignerModulePath. File-wide
// assumptions: L-COS-1, L-COS-3, L-COS-5, L-COS-8, L-COS-9, L-COS-10.

import "Vocabulary.spec";

using CoSignerPolicy as coSigner;
using RealSafeHarness as realSafe;

// The signature verdict model, identical to CoSigner.spec's (L-COS-1); a `using` alias is file-scoped,
// so the preamble is repeated. No rule is.

persistent ghost mapping(address => mapping(bytes32 => mapping(bytes => bool))) V;

// Only capCalled is read here; the others keep this summary body identical to CoSigner.spec's.
persistent ghost bool capCalled;
persistent ghost address capSigner;
persistent ghost bytes32 capHash;
persistent ghost bytes32 capSigHash;
persistent ghost uint256 capSigLen;
persistent ghost bool capVerdict;

function sigVerdict(address signer, bytes32 hash, bytes signature) returns bool {
    capCalled = true;
    capSigner = signer;
    capHash = hash;
    capSigHash = keccak256(signature);
    capSigLen = signature.length;
    capVerdict = V[signer][hash][signature];
    return capVerdict;
}

methods {
    // The summarized signature verdict (L-COS-1); internal library call site, CoSignerPolicy.sol:84.
    function SignatureChecker.isValidSignatureNow(address signer, bytes32 hash, bytes memory signature) internal returns (bool)
        => sigVerdict(signer, hash, signature);

    // Engine to policy, per-signature DISPATCH (D-009); every rule requires the resolved policy to be CoSignerPolicy,
    // so no claim rests on the default branch.
    function _.checkTransaction(address,address,uint256,bytes,SafePolicyGuardHarness.Operation,address,bytes,AccessSelector.T) external
        => DISPATCH [ CoSignerPolicy._ ] default NONDET;

    // Policy to Safe (CoSignerPolicy.sol:65-78), both view and hence STATICCALLs: Safe v1.5.0's own body when `safe` is
    // that Safe, a havoced return with no state effect otherwise (L-COS-3).
    function _.nonce() external => DISPATCH [ RealSafeHarness._ ] default NONDET;
    function _.getTransactionHash(
        address,uint256,bytes,SafePolicyGuardHarness.Operation,uint256,uint256,uint256,address,address,uint256
    ) external => DISPATCH [ RealSafeHarness._ ] default NONDET;

    // Guard views this spec reads.
    function getPolicy(address, address, bytes, SafePolicyGuardHarness.Operation) external returns (AccessSelector.T, address) envfree;
    function allowedCalls(address, uint256, bytes, SafePolicyGuardHarness.Operation) external returns (bool) envfree;

    // Reads W_COS_6 uses to close the policy's other pre-verdict reverts.
    function coSigner.getCoSigner(address, address, AccessSelector.T) external returns (address) envfree;
    function realSafe.nonce() external returns (uint256) envfree;
}

// The guard's CALL into CoSignerPolicy, observed from the guard side: persistent so the capture survives the revert
// that follows the policy's own. rc is the CALL's success flag.
persistent ghost bool polCalled;
persistent ghost uint256 polRc;

hook CALL(uint g, address addr, uint value, uint argsOffset, uint argsLength, uint retOffset, uint retLength) uint rc {
    if (executingContract == currentContract && addr == coSigner
        && selector == sig:coSigner.checkTransaction(address,address,uint256,bytes,CoSignerPolicy.Operation,address,bytes,AccessSelector.T).selector) {
        polCalled = true;
        polRc = rc;
    }
}

// `_decodeSelector` reverts `InvalidSelector` for 1-3 bytes of `data` (contracts/core/PolicyEngine.sol:247-255).
// badLen is declared in Vocabulary.spec.

// The engine's sentinels, `private` in PolicyEngine.sol:35,46, read by direct storage access (D-007).
definition checkingSafe() returns address = currentContract.$checkingSafe;
definition checkingModule() returns address = currentContract.$checkingModule;

// The module hook reaches a policy only off the escape hatch and with a decodable selector, `p` being the policy the
// engine then resolves. This is the rule's scope, not an assumption: the excluded branches revert
// or return before PolicyEngine.sol:200, so no co-signature is consulted on them.
function moduleHookReaches(address safe, address to, bytes data, SafePolicyGuardHarness.Operation op, address p) {
    require !badLen(data);
    require !allowedCalls(to, 0, data, op);
    AccessSelector.T a; address resolved;
    a, resolved = getPolicy(safe, to, data, op);
    require resolved == p;
}

// R-COS-6: from any guard state, a module transaction whose resolved policy is CoSignerPolicy reverts and the signature
// verdict is never consulted; if the guard reaches the policy, that call fails. That it is reached on normal entry is
// R_COS_6_reached. No verdict axiom: what the cosigner would accept no longer matters.
rule R_COS_6(
    env e,
    address to,
    uint256 value,
    bytes data,
    SafePolicyGuardHarness.Operation op,
    address module
) {
    // Safe v1.5.0 passes its caller, an enabled module, never 0 (ModuleManager.sol:104-107).
    require module != 0;
    require !capCalled && !polCalled;

    moduleHookReaches(e.msg.sender, to, data, op, coSigner);

    checkModuleTransaction@withrevert(e, to, value, data, op, module);

    assert lastReverted,
        "a module transaction whose policy is CoSignerPolicy is always denied";
    assert polCalled => polRc == 0,
        "when the guard reaches CoSignerPolicy, the policy call fails: ModulePathUnsupported";
    assert !capCalled,
        "the denial comes before the signature verdict";
}

// R-COS-6 on the normal entry path: with the engine's sentinels clear and no ETH sent, the guard does call
// CoSignerPolicy, that call fails and the verdict is never consulted. R_COS_6 proves the denial in every state, but
// its policy-call assert is conditional, since an earlier revert (for example a stale sentinel) also denies.
rule R_COS_6_reached(
    env e,
    address to,
    uint256 value,
    bytes data,
    SafePolicyGuardHarness.Operation op,
    address module
) {
    require checkingSafe() == 0 && checkingModule() == 0;
    require e.msg.value == 0;
    // A Safe is a contract, never address 0, which the guard rejects before resolving a policy.
    require e.msg.sender != 0;
    // A call to the guard itself is denied before any policy resolves (R-EC-17).
    require to != currentContract;
    require module != 0;
    require !capCalled && !polCalled;

    moduleHookReaches(e.msg.sender, to, data, op, coSigner);

    checkModuleTransaction@withrevert(e, to, value, data, op, module);

    assert lastReverted && polCalled && polRc == 0 && !capCalled,
        "on normal entry the guard calls CoSignerPolicy, the call fails and the verdict is not consulted";
}

// R-COS-6 non-vacuity witness (W_COS_6): from the Safe in scene, with the nonce advanced and a cosigner configured for
// the resolved access, so the module check is the only revert left before the verdict, the guard calls CoSignerPolicy
// with a non-zero module, that call fails before the verdict, and the hook reverts.
rule W_COS_6(
    env e,
    address to,
    uint256 value,
    bytes data,
    SafePolicyGuardHarness.Operation op,
    address module
) {
    require checkingSafe() == 0 && checkingModule() == 0;
    require e.msg.sender == realSafe;
    require module != 0;
    require !capCalled && !polCalled;
    moduleHookReaches(e.msg.sender, to, data, op, coSigner);

    // Closes the nonce underflow (CoSignerPolicy.sol:77) and NoCosignerConfigured (:82).
    require realSafe.nonce() >= 1;
    AccessSelector.T a; address p;
    a, p = getPolicy(e.msg.sender, to, data, op);
    require coSigner.getCoSigner(currentContract, realSafe, a) != 0;

    checkModuleTransaction@withrevert(e, to, value, data, op, module);

    satisfy lastReverted && polCalled && polRc == 0 && !capCalled,
        "with only the module check left before the verdict, the policy call fails and the verdict is not consulted";
}
