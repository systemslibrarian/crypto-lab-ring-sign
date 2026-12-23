"""The lab's LSAG ring signature over edwards25519, in plain Python.

For this classroom game only: it is slow, it is not constant-time, and it has
not been reviewed for real use. It follows the page's src/ring.ts step by step,
so a signature made here verifies on the page and a signature that the page
accepts verifies here: tests/test_kit.py verifies fixtures/vectors.json, and
the page's src/ring-challenge.test.ts verifies fixtures/kit-signature.json.

Pieces and where they come from:

- edwards25519 arithmetic and the key from a 32-byte seed: RFC 8032, Sections
  5.1.4 (addition and doubling), 5.1.5 (key generation) and 6 (the Python
  illustration this file starts from).
- H_p(P), the point that the key image uses: RFC 9380 hash_to_curve with the
  suite edwards25519_XMD:SHA-512_ELL2_RO_ (Sections 3, 5.2, 5.3.1, 7, 8.5 and
  Appendix G.2) and the lab's own DST, then the lab multiplies by the cofactor 8
  once more (src/ring.ts explains why).
- The challenge chain: Liu, Wei and Wong's LSAG with this lab's encoding:
  c_(i+1) = SHA-512("LSAG_CHALLENGE_V2" || ring || message || I || L_i || R_i),
  read as a big-endian number modulo the group order.
- The key image I = x * H_p(P): CryptoNote's per-key form, as on the page.
"""

import hashlib
import re
import secrets

# ─── edwards25519 (RFC 8032, Section 6) ─────────────────────────────────────

P = 2**255 - 19
D = -121665 * pow(121666, P - 2, P) % P
ORDER = 2**252 + 27742317777372353535851937790883648493
COFACTOR = 8
SQRT_M1 = pow(2, (P - 1) // 4, P)
IDENTITY = (0, 1, 1, 0)


def _inv(x):
    return pow(x, P - 2, P)


def point_add(a, b):
    """Add two points in extended coordinates (X, Y, Z, T)."""
    big_a = (a[1] - a[0]) * (b[1] - b[0]) % P
    big_b = (a[1] + a[0]) * (b[1] + b[0]) % P
    big_c = 2 * a[3] * b[3] * D % P
    big_d = 2 * a[2] * b[2] % P
    e, f, g, h = big_b - big_a, big_d - big_c, big_d + big_c, big_b + big_a
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def point_double(a):
    """2 * a, with the doubling formulas of RFC 8032, Section 5.1.4."""
    big_a = a[0] * a[0] % P
    big_b = a[1] * a[1] % P
    big_c = 2 * a[2] * a[2] % P
    h = big_a + big_b
    e = (h - (a[0] + a[1]) * (a[0] + a[1])) % P
    g = (big_a - big_b) % P
    f = (big_c + g) % P
    return (e * f % P, g * h % P, f * g % P, e * h % P)


def point_mul(scalar, point):
    """scalar * point for scalar >= 0, four bits at a time."""
    table = [IDENTITY, point]
    for _ in range(14):
        table.append(point_add(table[-1], point))
    result = IDENTITY
    for shift in range((max(scalar.bit_length(), 1) + 3) // 4 * 4 - 4, -1, -4):
        for _ in range(4):
            result = point_double(result)
        digit = (scalar >> shift) & 15
        if digit:
            result = point_add(result, table[digit])
    return result


def point_equal(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % P == 0 and (a[1] * b[2] - b[1] * a[2]) % P == 0


def is_identity(point):
    return point_equal(point, IDENTITY)


def _recover_x(y, sign):
    if y >= P:
        return None
    x2 = (y * y - 1) * _inv(D * y * y + 1)
    if x2 % P == 0:
        return None if sign else 0
    x = pow(x2, (P + 3) // 8, P)
    if (x * x - x2) % P != 0:
        x = x * SQRT_M1 % P
    if (x * x - x2) % P != 0:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


def _affine(x, y):
    return (x % P, y % P, 1, x * y % P)


BASE = _affine(_recover_x(4 * _inv(5) % P, 0), 4 * _inv(5) % P)


def encode_point(point):
    """The 32-byte encoding: y little-endian, with the low bit of x in the top bit."""
    z_inv = _inv(point[2])
    x = point[0] * z_inv % P
    y = point[1] * z_inv % P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def decode_point(data):
    """Decode 32 bytes, or raise ValueError when they are not a curve point."""
    if len(data) != 32:
        raise ValueError("a point is 32 bytes")
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        raise ValueError("not a point on edwards25519")
    return _affine(x, y)


# ─── keys (RFC 8032, Section 5.1.5) ─────────────────────────────────────────

def secret_scalar_from_seed(seed):
    """The clamped secret scalar of an Ed25519 private key (a 32-byte seed), modulo the order."""
    if len(seed) != 32:
        raise ValueError("an Ed25519 private key is 32 bytes")
    head = bytearray(hashlib.sha512(seed).digest()[:32])
    head[0] &= 248
    head[31] &= 127
    head[31] |= 64
    return int.from_bytes(head, "little") % ORDER


def public_key_from_seed(seed):
    return encode_point(point_mul(secret_scalar_from_seed(seed), BASE))


# ─── hash_to_curve, edwards25519_XMD:SHA-512_ELL2_RO_ (RFC 9380) ────────────

_J = 486662
_ELL2_C1 = (P + 3) // 8
_ELL2_C2 = pow(2, _ELL2_C1, P)
_ELL2_C4 = (P - 5) // 8


def _sqrt(x):
    """A square root modulo P (P = 5 mod 8)."""
    root = pow(x, (P + 3) // 8, P)
    if root * root % P != x % P:
        root = root * SQRT_M1 % P
    if root * root % P != x % P:
        raise ValueError("no square root")
    return root


# sqrt(-486664), the root with sgn0 = 0 (Appendix G.2.2).
_EDW_C1 = _sqrt(-486664 % P)
if _EDW_C1 % 2:
    _EDW_C1 = P - _EDW_C1


def expand_message_xmd(message, dst, length):
    """RFC 9380, Section 5.3.1, with SHA-512."""
    if len(dst) > 255 or length > 65535:
        raise ValueError("expand_message_xmd: input too long")
    ell = -(-length // 64)
    if ell > 255:
        raise ValueError("expand_message_xmd: output too long")
    dst_prime = dst + bytes([len(dst)])
    b_0 = hashlib.sha512(bytes(128) + message + length.to_bytes(2, "big") + b"\x00" + dst_prime).digest()
    blocks = [hashlib.sha512(b_0 + b"\x01" + dst_prime).digest()]
    for i in range(2, ell + 1):
        mixed = bytes(x ^ y for x, y in zip(b_0, blocks[-1]))
        blocks.append(hashlib.sha512(mixed + bytes([i]) + dst_prime).digest())
    return b"".join(blocks)[:length]


def hash_to_field(message, dst, count=2):
    """RFC 9380, Section 5.2, for GF(2^255 - 19) with L = 48."""
    data = expand_message_xmd(message, dst, 48 * count)
    return [int.from_bytes(data[48 * i:48 * (i + 1)], "big") % P for i in range(count)]


def _map_to_curve25519(u):
    """Appendix G.2.1, written with plain if-statements (not constant-time)."""
    tv1 = 2 * u * u % P
    xd = (tv1 + 1) % P
    x1n = -_J % P
    tv2 = xd * xd % P
    gxd = tv2 * xd % P
    gx1 = _J * tv1 % P
    gx1 = gx1 * x1n % P
    gx1 = (gx1 + tv2) % P
    gx1 = gx1 * x1n % P
    tv3 = gxd * gxd % P
    tv2 = tv3 * tv3 % P
    tv3 = tv3 * gxd % P
    tv3 = tv3 * gx1 % P
    tv2 = tv2 * tv3 % P
    y11 = pow(tv2, _ELL2_C4, P)
    y11 = y11 * tv3 % P
    y12 = y11 * SQRT_M1 % P
    y1 = y11 if y11 * y11 * gxd % P == gx1 else y12
    x2n = x1n * tv1 % P
    y21 = y11 * u % P * _ELL2_C2 % P
    y22 = y21 * SQRT_M1 % P
    gx2 = gx1 * tv1 % P
    y2 = y21 if y21 * y21 * gxd % P == gx2 else y22
    e3 = y1 * y1 * gxd % P == gx1
    xn = x1n if e3 else x2n
    y = y1 if e3 else y2
    if e3 != (y % 2 == 1):
        y = -y % P
    return xn, xd, y, 1


def map_to_curve(u):
    """Appendix G.2.2: Elligator 2 onto edwards25519, as an extended point."""
    x_mn, x_md, y_mn, y_md = _map_to_curve25519(u)
    xn = x_mn * y_md % P * _EDW_C1 % P
    xd = x_md * y_mn % P
    yn = (x_mn - x_md) % P
    yd = (x_mn + x_md) % P
    if xd * yd % P == 0:
        xn, xd, yn, yd = 0, 1, 1, 1
    return _affine(xn * _inv(xd), yn * _inv(yd))


def hash_to_curve(message, dst):
    """RFC 9380 hash_to_curve for edwards25519_XMD:SHA-512_ELL2_RO_ with the given DST."""
    u0, u1 = hash_to_field(message, dst, 2)
    return point_mul(COFACTOR, point_add(map_to_curve(u0), map_to_curve(u1)))


# ─── the lab's LSAG (src/ring.ts) ───────────────────────────────────────────

HASH_TO_POINT_DST = b"crypto-lab-ring-sign:LSAG:H2P:v1"
CHALLENGE_TAG = b"LSAG_CHALLENGE_V2"
MIN_RING, MAX_RING = 2, 11
_HEX32 = re.compile(r"[0-9a-f]{64}")


def hash_point(point):
    """H_p(P): hash_to_curve of the encoded key, then the lab's extra cofactor step."""
    return point_mul(COFACTOR, hash_to_curve(encode_point(point), HASH_TO_POINT_DST))


def scalar_hex(value):
    return format(value, "064x")


def scalar_from_hex(text):
    """A scalar on the wire: 64 lowercase hex digits, already below the group order."""
    if not isinstance(text, str) or not _HEX32.fullmatch(text):
        raise ValueError("scalar must be exactly 32 lowercase hexadecimal bytes")
    value = int(text, 16)
    if value >= ORDER:
        raise ValueError("scalar must be canonically smaller than the curve order")
    return value


def point_from_hex(text):
    """A point on the wire: 64 lowercase hex digits in the one canonical encoding."""
    if not isinstance(text, str) or not _HEX32.fullmatch(text):
        raise ValueError("point must be exactly 32 lowercase hexadecimal bytes")
    point = decode_point(bytes.fromhex(text))
    if encode_point(point).hex() != text:
        raise ValueError("point encoding is not canonical")
    return point


def _small_or_torsion(point):
    return is_identity(point_mul(COFACTOR, point)) or not is_identity(point_mul(ORDER, point))


def _encode_ring(points):
    return len(points).to_bytes(2, "big") + b"".join(encode_point(p) for p in points)


def _challenge(ring_bytes, message, key_image, l_point, r_point):
    digest = hashlib.sha512(
        CHALLENGE_TAG + ring_bytes + message.encode("utf-8")
        + encode_point(key_image) + encode_point(l_point) + encode_point(r_point)
    ).digest()
    return int.from_bytes(digest, "big") % ORDER


def _random_scalar(randbelow):
    return randbelow(ORDER - 1) + 1


def generate_ring_members(size, token_bytes=secrets.token_bytes):
    """Fresh members M1, M2, ...: each has an Ed25519 seed, its secret scalar and its public key."""
    if not isinstance(size, int) or isinstance(size, bool) or not MIN_RING <= size <= MAX_RING:
        raise ValueError("Ring size must be between 2 and 11")
    members = []
    for index in range(size):
        seed = token_bytes(32)
        scalar = secret_scalar_from_seed(seed)
        members.append({
            "id": f"M{index + 1}",
            "publicKeyHex": encode_point(point_mul(scalar, BASE)).hex(),
            "secretScalarHex": scalar_hex(scalar),
        })
    return members


def sign(message, members, signer_index, randbelow=secrets.randbelow):
    """An LSAG signature by members[signer_index], in the page's wire format (a verifier view)."""
    n = len(members)
    if not MIN_RING <= n <= MAX_RING:
        raise ValueError("Ring size must be between 2 and 11")
    if not isinstance(signer_index, int) or not 0 <= signer_index < n:
        raise ValueError("Signer index is out of range")
    points = [point_from_hex(m["publicKeyHex"]) for m in members]
    if len({encode_point(p) for p in points}) != n:
        raise ValueError("Ring public keys must be distinct")
    ring_bytes = _encode_ring(points)
    hp = [hash_point(p) for p in points]
    secret = scalar_from_hex(members[signer_index]["secretScalarHex"])
    if secret == 0:
        raise ValueError("Signer scalar must be non-zero")
    key_image = point_mul(secret, hp[signer_index])

    c = [0] * n
    s = [0] * n
    alpha = _random_scalar(randbelow)
    c[(signer_index + 1) % n] = _challenge(ring_bytes, message, key_image, point_mul(alpha, BASE), point_mul(alpha, hp[signer_index]))
    i = (signer_index + 1) % n
    while i != signer_index:
        s[i] = _random_scalar(randbelow)
        l_point = point_add(point_mul(s[i], BASE), point_mul(c[i], points[i]))
        r_point = point_add(point_mul(s[i], hp[i]), point_mul(c[i], key_image))
        c[(i + 1) % n] = _challenge(ring_bytes, message, key_image, l_point, r_point)
        i = (i + 1) % n
    s[signer_index] = (alpha - c[signer_index] * secret) % ORDER
    return {
        "ring": [{"id": m["id"], "publicKeyHex": m["publicKeyHex"]} for m in members],
        "c0Hex": scalar_hex(c[0]),
        "responsesHex": [scalar_hex(v) for v in s],
        "keyImageHex": encode_point(key_image).hex(),
        "message": message,
    }


def verify(message, view):
    """True when `view` is a valid LSAG signature on `message`; malformed input is simply invalid."""
    try:
        ring = view["ring"]
        responses = view["responsesHex"]
        if not isinstance(ring, list) or not isinstance(responses, list):
            return False
        if not MIN_RING <= len(ring) <= MAX_RING or len(responses) != len(ring):
            return False
        if view["message"] != message:
            return False
        key_image = point_from_hex(view["keyImageHex"])
        if is_identity(key_image) or _small_or_torsion(key_image):
            return False
        c0 = scalar_from_hex(view["c0Hex"])
        points = [point_from_hex(member["publicKeyHex"]) for member in ring]
        if len({encode_point(p) for p in points}) != len(points):
            return False
        if any(_small_or_torsion(p) for p in points):
            return False
        ring_bytes = _encode_ring(points)
        c = c0
        for point, response in zip(points, responses):
            s = scalar_from_hex(response)
            l_point = point_add(point_mul(s, BASE), point_mul(c, point))
            r_point = point_add(point_mul(s, hash_point(point)), point_mul(c, key_image))
            c = _challenge(ring_bytes, message, key_image, l_point, r_point)
        return c == c0
    except (KeyError, TypeError, ValueError, AttributeError):
        return False
