def adversary(oracle) -> int:
    signature = oracle.signature()
    # No field names the signer, and both responses look like random numbers.
    # To test whether keyImageHex belongs to M1's key or to M2's key, a program
    # would have to solve the decisional Diffie-Hellman (DDH) problem on this
    # curve, which is believed to be hard. So no known program beats a guess.
    _ = signature
    return 0
