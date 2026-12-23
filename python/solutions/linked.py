def adversary(oracle) -> int:
    pair = oracle.pair()
    reference = pair["reference"]
    challenge = pair["challenge"]
    # The key image I = x * Hp(P) depends only on the signer's key pair.
    # A new message and new random numbers change c0 and the responses, not I.
    # Same key image: the same key signed both (b = 0). Different: M2 signed (b = 1).
    return 0 if reference["keyImageHex"] == challenge["keyImageHex"] else 1
