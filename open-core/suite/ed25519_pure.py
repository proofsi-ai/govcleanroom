#!/usr/bin/env python3
"""Pure-Python RFC 8032 Ed25519 implementation (Python stdlib only).

$0 burn, 100% offline, zero external dependencies (uses only hashlib, base64,
and secrets). Implements Ed25519 key derivation, signing, and strict signature
verification per RFC 8032 Sections 5.1.5 - 5.1.7, validated against RFC 8032
Section 7.1 test vectors.

Security notes:
  - Small-order / identity rejection: verify() rejects any public key A or
    signature point R for which [8]P is the identity point (0, 1). This rejects
    the identity point and all 8 low-order torsion points, blocking the
    R = identity, S = 0 universal-forgery construction.
  - Timing: the pure-Python scalar multiplication is variable-time. It is
    intended for offline verification and sample/testing workflows. Production
    signing should use constant-time implementations or hardware-backed keys.
  - This is a pure-Python standard-library RFC 8032 implementation and is not a
    FIPS 140-3 validated cryptographic module.
"""
from __future__ import annotations

import base64
import hashlib
import secrets

# Curve parameters for Edwards25519 (RFC 8032 Section 5.1)
P = (1 << 255) - 19
L = (1 << 252) + 27742317777372353535851937790883648493
D = (-121665 * pow(121666, P - 2, P)) % P
I_CONST = pow(2, (P - 1) // 4, P)  # sqrt(-1) mod P

# Base point B = (Bx, By)
_BY = (4 * pow(5, P - 2, P)) % P


def _recover_x(y: int, sign: int) -> int | None:
    if y >= P:
        return None
    y2 = (y * y) % P
    u = (y2 - 1) % P
    v = (D * y2 + 1) % P
    v3 = (v * v * v) % P
    v7 = (v3 * v3 * v) % P
    x = (u * v3 * pow((u * v7) % P, (P - 5) // 8, P)) % P
    vx2 = (v * x * x) % P
    if vx2 == u:
        pass
    elif vx2 == (-u) % P:
        x = (x * I_CONST) % P
    else:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = P - x
    return x


_BX = _recover_x(_BY, 0)
assert _BX is not None

# Extended homogeneous coordinates (X, Y, Z, T) where x = X/Z, y = Y/Z, xy = T/Z
Point = tuple[int, int, int, int]
IDENTITY: Point = (0, 1, 1, 0)
BASE_POINT: Point = (_BX, _BY, 1, (_BX * _BY) % P)


def _point_add(p1: Point, p2: Point) -> Point:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % P
    b = ((y1 + x1) * (y2 + x2)) % P
    c = (2 * D * t1 * t2) % P
    d = (2 * z1 * z2) % P
    e = (b - a) % P
    f = (d - c) % P
    g = (d + c) % P
    h = (b + a) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _point_double(p1: Point) -> Point:
    x1, y1, z1, _ = p1
    a = (x1 * x1) % P
    b = (y1 * y1) % P
    c = (2 * z1 * z1) % P
    h = (a + b) % P
    e = (h - ((x1 + y1) * (x1 + y1)) % P) % P
    g = (a - b) % P
    f = (c + g) % P
    return ((e * f) % P, (g * h) % P, (f * g) % P, (e * h) % P)


def _scalar_mult(s: int, pt: Point) -> Point:
    q: Point = IDENTITY
    cur = pt
    k = s
    while k > 0:
        if k & 1:
            q = _point_add(q, cur)
        cur = _point_double(cur)
        k >>= 1
    return q


def _point_equal(p1: Point, p2: Point) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return ((x1 * z2 - x2 * z1) % P == 0) and ((y1 * z2 - y2 * z1) % P == 0)


def _encode_point(pt: Point) -> bytes:
    x, y, z, _ = pt
    zi = pow(z, P - 2, P)
    nx = (x * zi) % P
    ny = (y * zi) % P
    encoded = ny | ((nx & 1) << 255)
    return encoded.to_bytes(32, "little")


def _decode_point(b: bytes) -> Point | None:
    if len(b) != 32:
        return None
    n = int.from_bytes(b, "little")
    y = n & ((1 << 255) - 1)
    sign = n >> 255
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % P)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _clamp_scalar(h_prefix: bytes) -> int:
    a = bytearray(h_prefix)
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little")


def public_key_from_seed(seed: bytes) -> bytes:
    """Derive 32-byte Ed25519 public key from a 32-byte private seed (RFC 8032 5.1.5)."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    h = _sha512(bytes(seed))
    s = _clamp_scalar(h[:32])
    return _encode_point(_scalar_mult(s, BASE_POINT))


def generate_keypair() -> tuple[bytes, bytes]:
    """Generate a fresh (32-byte seed, 32-byte public key) Ed25519 keypair."""
    seed = secrets.token_bytes(32)
    return seed, public_key_from_seed(seed)


def sign(seed: bytes, message: bytes) -> bytes:
    """Sign message with a 32-byte Ed25519 private seed (RFC 8032 5.1.6)."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    if not isinstance(message, (bytes, bytearray)):
        raise ValueError("message must be bytes")
    msg = bytes(message)
    h = _sha512(bytes(seed))
    s = _clamp_scalar(h[:32])
    prefix = h[32:]
    pub = _encode_point(_scalar_mult(s, BASE_POINT))
    r = int.from_bytes(_sha512(prefix + msg), "little") % L
    r_enc = _encode_point(_scalar_mult(r, BASE_POINT))
    k = int.from_bytes(_sha512(r_enc + pub + msg), "little") % L
    s_val = (r + k * s) % L
    return r_enc + s_val.to_bytes(32, "little")


def is_small_order(pt: Point) -> bool:
    """True if [8]pt is the identity (pt is the identity or a low-order torsion point)."""
    return _point_equal(_scalar_mult(8, pt), IDENTITY)


def verify(pubkey: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte Ed25519 signature against a 32-byte public key (RFC 8032 5.1.7).

    Rejects small-order / identity public keys A and signature points R
    (where [8]P is the identity), e.g. the R = identity, S = 0 forgery.
    """
    if not (isinstance(pubkey, (bytes, bytearray)) and len(pubkey) == 32):
        return False
    if not (isinstance(signature, (bytes, bytearray)) and len(signature) == 64):
        return False
    if not isinstance(message, (bytes, bytearray)):
        return False
    pub_b = bytes(pubkey)
    sig_b = bytes(signature)
    msg = bytes(message)

    a_pt = _decode_point(pub_b)
    if a_pt is None:
        return False
    if is_small_order(a_pt):
        return False
    r_bytes = sig_b[:32]
    r_pt = _decode_point(r_bytes)
    if r_pt is None:
        return False
    if is_small_order(r_pt):
        return False
    s_val = int.from_bytes(sig_b[32:], "little")
    if s_val >= L:
        return False

    k = int.from_bytes(_sha512(r_bytes + pub_b + msg), "little") % L
    lhs = _scalar_mult(s_val, BASE_POINT)
    rhs = _point_add(r_pt, _scalar_mult(k, a_pt))
    return _point_equal(lhs, rhs)


def key_id(pubkey: bytes) -> str:
    """Return first 16 hex chars of SHA-256(pubkey)."""
    return hashlib.sha256(pubkey).hexdigest()[:16]


def b64_encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def b64_decode(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"), validate=True)


# RFC 8032 Section 7.1 Test Vectors 1, 2, 3
RFC8032_TEST_VECTORS = [
    {
        "name": "RFC 8032 Section 7.1 TEST 1 (empty message)",
        "seed": "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
        "pubkey": "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "message": "",
        "signature": (
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        ),
    },
    {
        "name": "RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)",
        "seed": "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
        "pubkey": "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "message": "72",
        "signature": (
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
            "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
        ),
    },
    {
        "name": "RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)",
        "seed": "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
        "pubkey": "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
        "message": "af82",
        "signature": (
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
            "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
        ),
    },
]


def self_test() -> bool:
    """Verify against RFC 8032 Section 7.1 test vectors 1-3."""
    for v in RFC8032_TEST_VECTORS:
        seed = bytes.fromhex(v["seed"])
        pub = bytes.fromhex(v["pubkey"])
        msg = bytes.fromhex(v["message"])
        sig = bytes.fromhex(v["signature"])
        if public_key_from_seed(seed) != pub:
            return False
        if sign(seed, msg) != sig:
            return False
        if not verify(pub, msg, sig):
            return False
        # 1-bit flip must fail
        bad_sig = bytearray(sig)
        bad_sig[0] ^= 0x01
        if verify(pub, msg, bytes(bad_sig)):
            return False
    return True


if __name__ == "__main__":
    ok = self_test()
    print("RFC 8032 Ed25519 self-test:", "PASS" if ok else "FAIL")
    raise SystemExit(0 if ok else 1)
