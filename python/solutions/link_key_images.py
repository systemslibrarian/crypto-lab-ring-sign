def adversary(oracle) -> int:
    pair = oracle.pair()
    return 0 if pair["reference"]["keyImageHex"] == pair["challenge"]["keyImageHex"] else 1
