def hex(value):
    return bytes(value).hex()


def xor(left, right):
    if len(left) != len(right):
        raise ValueError("xor inputs must have equal length")
    return bytes(a ^ b for a, b in zip(left, right))


def blocks(value, size):
    if size <= 0:
        raise ValueError("block size must be positive")
    return [bytes(value[index:index + size]) for index in range(0, len(value), size)]


def concat(*values):
    return b"".join(bytes(value) for value in values)


def equal(left, right):
    return bytes(left) == bytes(right)


def complement(value):
    return bytes(byte ^ 0xFF for byte in value)


def fill(value, length):
    if not isinstance(value, int) or value < 0 or value > 255:
        raise ValueError("fill byte must be between 0 and 255")
    return bytes([value]) * length
