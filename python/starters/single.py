def adversary(oracle) -> int:
    signature = oracle.signature()
    # TODO: inspect only this verifier transcript, then guess signer 0 or 1.
    _ = signature
    return 0
