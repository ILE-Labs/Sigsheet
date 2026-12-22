"""SLH-DSA (FIPS 205): verification with all 12 parameter sets, and key generation and signing for authoring only.

Written from the standard (https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf); the algorithm, table and section
numbers below are its own. It is the pure form with an empty context, the one the deployed lock checks: the bytes
signed are 0x00 0x00, then the message
(https://github.com/nervosnetwork/quantum-resistant-lock-script/blob/a4c988a3ca2165581469b440f99aa4c8835abe35/contracts/c-sphincs-all-in-one-lock/ckb-sphincsplus-root-lock.c#L413-L421).

`keygen` and `sign` are used only by the one-time authoring of new vector signatures and by the tests; building and
checking the vectors never sign.
"""

import hashlib
import hmac
from dataclasses import dataclass
from itertools import islice

# The address types (section 4.2).
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)


@dataclass(frozen=True, slots=True)
class ParameterSet:
    """A row of Table 2. lg_w is 4 in every row, so a WOTS+ signature is 2n + 3 chains of 16 values."""

    name: str
    n: int
    h: int
    d: int
    a: int
    k: int

    @property
    def tree_height(self) -> int:
        return self.h // self.d

    @property
    def public_key_size(self) -> int:
        return 2 * self.n

    @property
    def signature_size(self) -> int:
        return self.n * (1 + self.k * (1 + self.a) + self.h + self.d * (2 * self.n + 3))


_ROWS = {
    "128f": (16, 66, 22, 6, 33),
    "128s": (16, 63, 7, 12, 14),
    "192f": (24, 66, 22, 8, 33),
    "192s": (24, 63, 7, 14, 17),
    "256f": (32, 68, 17, 9, 35),
    "256s": (32, 64, 8, 14, 22),
}
PARAMETER_SETS = {
    name: ParameterSet(name, *row)
    for family in ("SHA2", "SHAKE")
    for size, row in _ROWS.items()
    for name in (f"SLH-DSA-{family}-{size}",)
}


class _Hashes:
    """The hash functions of section 11 for one public seed: F, which is PRF too, and T for longer input (H and T_l).

    The SHA2 sets pad the seed to a whole block, hashed here once, and compress the address to 22 bytes; above n = 16
    they use SHA-512 for longer input. The SHAKE sets hash the seed and the whole address with SHAKE256.
    """

    def __init__(self, ps: ParameterSet, seed: bytes):
        n = ps.n
        self.shake = "SHAKE" in ps.name
        if self.shake:
            self._f = self._t = hashlib.shake_256(seed)
            self._cut = lambda h: h.digest(n)
        else:
            self._f = hashlib.sha256(seed + bytes(64 - n))
            self._t = self._f if n == 16 else hashlib.sha512(seed + bytes(128 - n))
            self._cut = lambda h: h.digest()[:n]

    def address(self, layer: int, tree: int, kind: int, a: int = 0, b: int = 0, c: int = 0) -> bytes:
        words = a.to_bytes(4) + b.to_bytes(4) + c.to_bytes(4)
        if self.shake:
            return layer.to_bytes(4) + tree.to_bytes(12) + kind.to_bytes(4) + words
        return layer.to_bytes(1) + tree.to_bytes(8) + kind.to_bytes(1) + words

    def f(self, address: bytes, data: bytes) -> bytes:
        h = self._f.copy()
        h.update(address + data)
        return self._cut(h)

    def t(self, address: bytes, data: bytes) -> bytes:
        h = self._t.copy()
        h.update(address + data)
        return self._cut(h)


def _message_digest(ps: ParameterSet, r: bytes, public_key: bytes, m: bytes) -> tuple[list[int], int, int]:
    """H_msg (section 11), cut as in Algorithm 20: the k FORS leaves, the tree and the leaf that signs."""
    n, tree_bits = ps.n, ps.h - ps.tree_height
    sizes = ((ps.k * ps.a + 7) // 8, (tree_bits + 7) // 8, (ps.tree_height + 7) // 8)
    if "SHAKE" in ps.name:
        digest = hashlib.shake_256(r + public_key + m).digest(sum(sizes))
    else:
        sha = hashlib.sha256 if n == 16 else hashlib.sha512
        seed = r + public_key[:n] + sha(r + public_key + m).digest()
        digest = b"".join(sha(seed + i.to_bytes(4)).digest() for i in range(3))
    fors = int.from_bytes(digest[: sizes[0]]) >> (8 * sizes[0] - ps.k * ps.a)
    tree = int.from_bytes(digest[sizes[0] : sizes[0] + sizes[1]])
    leaf = int.from_bytes(digest[sizes[0] + sizes[1] : sum(sizes)])
    leaves = [fors >> (ps.a * i) & ((1 << ps.a) - 1) for i in reversed(range(ps.k))]
    return leaves, tree & ((1 << tree_bits) - 1), leaf & ((1 << ps.tree_height) - 1)


def _digits(node: bytes) -> list[int]:
    """The WOTS+ digits of a node: its hex digits, then the three of their checksum (Algorithms 7 and 8)."""
    digits = [d for b in node for d in (b >> 4, b & 15)]
    checksum = sum(15 - d for d in digits)
    return [*digits, checksum >> 8, checksum >> 4 & 15, checksum & 15]


def _chain(hashes: _Hashes, value: bytes, start: int, end: int, address: bytes) -> bytes:
    """Algorithm 5: from the chain's value at `start` to the one at `end`; `address` ends before the hash address."""
    for j in range(start, end):
        value = hashes.f(address + j.to_bytes(4), value)
    return value


def _climb(hashes: _Hashes, node: bytes, index: int, path: list[bytes], where: tuple[int, int, int, int]) -> bytes:
    """The root above `node`, the leaf at `index`, from its authentication path (Algorithms 11 and 17)."""
    for height, sibling in enumerate(path, 1):
        pair = sibling + node if index & 1 else node + sibling
        index >>= 1
        node = hashes.t(hashes.address(*where, height, index), pair)
    return node


def verify(ps: ParameterSet, public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Algorithms 24 and 20, with an empty context."""
    if len(public_key) != ps.public_key_size or len(signature) != ps.signature_size:
        return False
    n = ps.n
    hashes = _Hashes(ps, public_key[:n])
    blocks = iter([signature[i : i + n] for i in range(0, len(signature), n)])
    leaves, tree, leaf = _message_digest(ps, next(blocks), public_key, b"\x00\x00" + message)
    roots = []
    for i, choice in enumerate(leaves):
        index = (i << ps.a) + choice
        node = hashes.f(hashes.address(0, tree, FORS_TREE, leaf, 0, index), next(blocks))
        roots.append(_climb(hashes, node, index, list(islice(blocks, ps.a)), (0, tree, FORS_TREE, leaf)))
    node = hashes.t(hashes.address(0, tree, FORS_ROOTS, leaf), b"".join(roots))
    for layer in range(ps.d):
        if layer:
            leaf, tree = tree & ((1 << ps.tree_height) - 1), tree >> ps.tree_height
        ends = [
            _chain(hashes, next(blocks), digit, 15, hashes.address(layer, tree, WOTS_HASH, leaf, i)[:-4])
            for i, digit in enumerate(_digits(node))
        ]
        node = hashes.t(hashes.address(layer, tree, WOTS_PK, leaf), b"".join(ends))
        node = _climb(hashes, node, leaf, list(islice(blocks, ps.tree_height)), (layer, tree, TREE, 0))
    return node == public_key[n:]


# ------------------------------------------------------------------ authoring only


def _secrets(hashes: _Hashes, ps: ParameterSet, sk_seed: bytes, layer: int, tree: int, leaf: int) -> list[bytes]:
    """The starts of a WOTS+ key's chains (Algorithm 6)."""
    return [hashes.f(hashes.address(layer, tree, WOTS_PRF, leaf, i), sk_seed) for i in range(2 * ps.n + 3)]


def _levels(hashes: _Hashes, leaves: list[bytes], first: int, where: tuple[int, int, int, int]) -> list[list[bytes]]:
    """A Merkle tree's nodes, level by level (Algorithms 9 and 15); `first` is its first leaf's index."""
    levels = [leaves]
    while len(levels[-1]) > 1:
        below, height = levels[-1], len(levels)
        pairs = zip(below[::2], below[1::2], strict=True)
        levels.append(
            [hashes.t(hashes.address(*where, height, (first >> height) + i), a + b) for i, (a, b) in enumerate(pairs)]
        )
    return levels


def _path(levels: list[list[bytes]], index: int) -> list[bytes]:
    return [level[index >> height ^ 1] for height, level in enumerate(levels[:-1])]


def _xmss(hashes: _Hashes, ps: ParameterSet, sk_seed: bytes, layer: int, tree: int) -> list[list[bytes]]:
    """One XMSS tree of the hypertree: its leaves are the WOTS+ public keys."""
    leaves = []
    for leaf in range(1 << ps.tree_height):
        ends = [
            _chain(hashes, start, 0, 15, hashes.address(layer, tree, WOTS_HASH, leaf, i)[:-4])
            for i, start in enumerate(_secrets(hashes, ps, sk_seed, layer, tree, leaf))
        ]
        leaves.append(hashes.t(hashes.address(layer, tree, WOTS_PK, leaf), b"".join(ends)))
    return _levels(hashes, leaves, 0, (layer, tree, TREE, 0))


def keygen(ps: ParameterSet, seeds: bytes) -> tuple[bytes, bytes]:
    """Algorithm 18, from SK.seed || SK.prf || PK.seed: the private key and the public key."""
    n = ps.n
    if len(seeds) != 3 * n:
        raise ValueError(f"{ps.name} takes {3 * n} bytes of seeds")
    ((root,),) = _xmss(_Hashes(ps, seeds[2 * n :]), ps, seeds[:n], ps.d - 1, 0)[-1:]
    return seeds + root, seeds[2 * n :] + root


def sign(ps: ParameterSet, private_key: bytes, message: bytes, randomness: bytes | None = None) -> bytes:
    """Algorithms 22 and 19, with an empty context; without `randomness`, the deterministic variant."""
    n = ps.n
    sk_seed, sk_prf, public_key = private_key[:n], private_key[n : 2 * n], private_key[2 * n :]
    hashes, m = _Hashes(ps, public_key[:n]), b"\x00\x00" + message
    salt = public_key[:n] if randomness is None else randomness
    if hashes.shake:
        r = hashlib.shake_256(sk_prf + salt + m).digest(n)
    else:
        r = hmac.digest(sk_prf, salt + m, "sha256" if n == 16 else "sha512")[:n]
    leaves, tree, leaf = _message_digest(ps, r, public_key, m)
    out, roots = [r], []
    for i, choice in enumerate(leaves):
        first = i << ps.a
        secret = [hashes.f(hashes.address(0, tree, FORS_PRF, leaf, 0, first + j), sk_seed) for j in range(1 << ps.a)]
        nodes = [hashes.f(hashes.address(0, tree, FORS_TREE, leaf, 0, first + j), s) for j, s in enumerate(secret)]
        levels = _levels(hashes, nodes, first, (0, tree, FORS_TREE, leaf))
        out += [secret[choice], *_path(levels, choice)]
        roots += levels[-1]
    node = hashes.t(hashes.address(0, tree, FORS_ROOTS, leaf), b"".join(roots))
    for layer in range(ps.d):
        if layer:
            leaf, tree = tree & ((1 << ps.tree_height) - 1), tree >> ps.tree_height
        starts = _secrets(hashes, ps, sk_seed, layer, tree, leaf)
        out += [
            _chain(hashes, start, 0, digit, hashes.address(layer, tree, WOTS_HASH, leaf, i)[:-4])
            for i, (start, digit) in enumerate(zip(starts, _digits(node), strict=True))
        ]
        levels = _xmss(hashes, ps, sk_seed, layer, tree)
        out += _path(levels, leaf)
        (node,) = levels[-1]
    return b"".join(out)
