def adversary(oracle) -> int:
    signature = oracle.signature()
    # signature is a dict with what a verifier sees:
    #   ring          the two members M1 and M2, each with "id" and "publicKeyHex"
    #   c0Hex         the start value of the challenge chain
    #   responsesHex  one response for each member, in ring order
    #   keyImageHex   the key image of the signer's key
    #   message       the signed text
    # TODO: decide who signed. Return 0 for M1 or 1 for M2.
    return 0
