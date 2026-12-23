def adversary(oracle) -> int:
    pair = oracle.pair()
    reference = pair["reference"]  # signed by M1
    challenge = pair["challenge"]  # signed by M1 (b = 0) or by M2 (b = 1)
    # Each one is a dict with what a verifier sees:
    # ring, c0Hex, responsesHex, keyImageHex and message.
    # TODO: return 0 if the same key signed both, or 1 if M2 signed challenge.
    return 0
