"""Program-derived-address derivation, as documented for Solana.

create_program_address hashes the seeds, the program id and the marker
b"ProgramDerivedAddress" and rejects the result if it lands on the ed25519
curve. find_program_address walks the bump from 255 down to 0 until the
result is off-curve.
"""
import hashlib

from .base58 import b58encode

P = 2 ** 255 - 19
D = (-121665 * pow(121666, P - 2, P)) % P
PDA_MARKER = b"ProgramDerivedAddress"


def is_on_curve(data: bytes) -> bool:
    """True when the 32 bytes decode to a point on edwards25519."""
    if len(data) != 32:
        return False
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    if y >= P:
        return False
    yy = (y * y) % P
    num = (yy - 1) % P
    den = (D * yy + 1) % P
    if den == 0:
        return False
    x2 = num * pow(den, P - 2, P) % P
    if x2 == 0:
        return True
    return pow(x2, (P - 1) // 2, P) == 1


def create_program_address(seeds, program_id: bytes):
    h = hashlib.sha256()
    for seed in seeds:
        if len(seed) > 32:
            raise ValueError("seed longer than 32 bytes")
        h.update(seed)
    h.update(program_id)
    h.update(PDA_MARKER)
    digest = h.digest()
    if is_on_curve(digest):
        return None
    return digest


def find_program_address(seeds, program_id: bytes):
    for bump in range(255, -1, -1):
        candidate = create_program_address(list(seeds) + [bytes([bump])], program_id)
        if candidate is not None:
            return b58encode(candidate), bump
    raise ValueError("no viable bump seed found")
