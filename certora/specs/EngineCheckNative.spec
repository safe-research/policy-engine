// EngineCheckNative.spec: W-EC-1(h) alone, in its own spec and conf because the class needs
// NativeTransferPolicy in the engine-to-policy DISPATCH list and a methods entry is per spec; adding it to
// EngineCheck.spec would change the closed scene of L-W0-2 for every iff row there. Class (h) is
// NativeTransferPolicy on the CALL fallback key: it denies calls carrying calldata and still allows a plain
// value transfer to any to (NativeTransferPolicy.sol:44-47). Conf: EngineCheckNative (L-W0-SENDER).

import "Common.spec";

using NativeTransferPolicy as nativeTransfer;

methods {
    function _.checkTransaction(address,address,uint256,bytes,SafePolicyGuardHarness.Operation,address,bytes,AccessSelector.T) external
        => DISPATCH [ NativeTransferPolicy._, MockPolicyHarness._ ] default NONDET;
    function _.configure(address,AccessSelector.T,bytes) external
        => DISPATCH [ NativeTransferPolicy._, MockPolicyHarness._ ] default NONDET;
}

// W-EC-1(h), denial: with NativeTransferPolicy serving the call from P[s][fb(CALL)], the owner hook reverts on calldata
// of at least 4 bytes, at every value and every to but the guard, whose hatch needs no policy (R-EC-11). Key 0, where
// to == 0 with a zero selector is the fallback key itself, is included. 1 to 3 bytes revert InvalidSelector in the
// engine (R-EC-9), which `exactKey` drops here. Assert-shaped: the mutation run shows it can fail.
rule R_EC_nativeFallbackDeniesCalldata(env e, address to, uint256 value, bytes data, uint256 safeTxGas, uint256 baseGas,
                                       uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures,
                                       address msgSender) {
    require e.msg.sender != 0;
    SafePolicyGuardHarness.Operation op = lib.opCall();
    address s = e.msg.sender;
    require policyAt(s, exactKey(to, data, op)) == 0 || exactKey(to, data, op) == fallbackKey(op);
    require policyAt(s, fallbackKey(op)) == nativeTransfer;
    require data.length > 0 && to != currentContract;
    checkTransaction@withrevert(e, to, value, data, op, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver,
        signatures, msgSender);
    assert lastReverted, "NativeTransferPolicy on the CALL fallback denies a call carrying calldata";
}

// W-EC-1(h), success: the same scene lets a plain transfer through, value > 0 and empty data, for a to != 0.
rule W_EC_1_h_plainTransfer(env e, address to, uint256 value, bytes data, uint256 safeTxGas, uint256 baseGas,
                            uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures,
                            address msgSender) {
    require e.msg.sender != 0;
    SafePolicyGuardHarness.Operation op = lib.opCall();
    address s = e.msg.sender;
    require policyAt(s, exactKey(to, data, op)) == 0;
    require policyAt(s, fallbackKey(op)) == nativeTransfer;
    require value > 0 && data.length == 0;
    checkTransaction(e, to, value, data, op, safeTxGas, baseGas, gasPrice, gasToken, refundReceiver,
        signatures, msgSender);
    satisfy checkingSafe() == 0 && to != 0;
}
