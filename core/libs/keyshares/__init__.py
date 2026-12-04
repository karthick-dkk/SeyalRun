"""Shamir secret sharing over GF(2^8), for the built-in sealed vault's master key.

The vault master key (32 bytes) is split into ``n`` recovery shares, any ``k`` of
which rebuild it; fewer than ``k`` reveal nothing about it. Each byte of the
secret is the constant term of its own random polynomial of degree ``k - 1``;
share ``x`` holds every polynomial evaluated at ``x`` (1..255).

Shares are typed by people (custodians), so the text form carries a checksum and
the threshold: ``srk1-<k>-<x>-<base32 payload>-<check>``. A mistyped share is
refused when it is entered, not discovered later as a wrong key.
"""

from __future__ import annotations

import base64
import hashlib
import secrets

_PREFIX = "srk1"


def _gf_mul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a & 0x100:
            a ^= 0x11B  # AES polynomial x^8 + x^4 + x^3 + x + 1
        b >>= 1
    return r


def _gf_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("no inverse of 0 in GF(256)")
    # a^254 = a^-1 in GF(256)
    r, e = 1, 254
    while e:
        if e & 1:
            r = _gf_mul(r, a)
        a = _gf_mul(a, a)
        e >>= 1
    return r


def split(secret: bytes, n: int, k: int) -> list[tuple[int, bytes]]:
    """Split ``secret`` into ``n`` shares, any ``k`` of which rebuild it."""
    if not 2 <= k <= n <= 255:
        raise ValueError("need 2 <= threshold <= shares <= 255")
    if not secret:
        raise ValueError("empty secret")
    coeffs = [[b] + [secrets.randbelow(256) for _ in range(k - 1)] for b in secret]
    shares = []
    for x in range(1, n + 1):
        ys = bytearray()
        for poly in coeffs:
            # Horner, highest degree first
            y = 0
            for c in reversed(poly):
                y = _gf_mul(y, x) ^ c
            ys.append(y)
        shares.append((x, bytes(ys)))
    return shares


def combine(shares: list[tuple[int, bytes]]) -> bytes:
    """Rebuild the secret from ``k`` or more distinct shares (Lagrange at 0)."""
    if len(shares) < 2:
        raise ValueError("need at least two shares")
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs) or any(not 1 <= x <= 255 for x in xs):
        raise ValueError("shares must have distinct x values in 1..255")
    length = len(shares[0][1])
    if any(len(y) != length for _, y in shares):
        raise ValueError("shares are of different lengths")
    out = bytearray(length)
    for i, (xi, yi) in enumerate(shares):
        # Lagrange basis at 0: prod x_j / (x_j - x_i); subtraction is XOR in GF(2^8)
        num, den = 1, 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = _gf_mul(num, xj)
                den = _gf_mul(den, xj ^ xi)
        basis = _gf_mul(num, _gf_inv(den))
        for b in range(length):
            out[b] ^= _gf_mul(yi[b], basis)
    return bytes(out)


def _check(body: str) -> str:
    return hashlib.sha256(body.encode("ascii")).hexdigest()[:8]


def encode_share(x: int, y: bytes, k: int) -> str:
    payload = base64.b32encode(y).decode("ascii").rstrip("=").lower()
    body = f"{_PREFIX}-{k}-{x}-{payload}"
    return f"{body}-{_check(body)}"


def decode_share(text: str) -> tuple[int, bytes, int]:
    """Returns (x, y, threshold). Raises ValueError on a malformed or mistyped share."""
    t = "".join(text.split()).lower()
    parts = t.split("-")
    if len(parts) != 5 or parts[0] != _PREFIX:
        raise ValueError("not a SeyalRun recovery share")
    body = "-".join(parts[:4])
    if not secrets.compare_digest(_check(body), parts[4]):
        raise ValueError("share checksum does not match (typing error?)")
    try:
        k, x = int(parts[1]), int(parts[2])
        pad = "=" * (-len(parts[3]) % 8)
        y = base64.b32decode(parts[3].upper() + pad)
    except (ValueError, base64.binascii.Error) as exc:
        raise ValueError("share is malformed") from exc
    if not 2 <= k <= 255 or not 1 <= x <= 255:
        raise ValueError("share is malformed")
    return x, y, k
