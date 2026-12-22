"""The Sigsheet file: exactly seven top-level fields, each with its shape, to and from the parsed JSON value.

version           "0x1"
transaction       the transaction in CKB RPC JSON, with its witness templates
context           {transaction hash: raw previous transaction}
headers           {block hash: header}
inclusion_proofs  {transaction hash: transaction proof}
multisig_configs  {blake160(multisig script): {public_key_hashes, require_first_n, threshold}}
signatures        {lock script hash: {signer key hash: 65-byte signature}}

For the quantum-resistant lock, a config is {lock args: {public_keys, require_first_n, threshold}} and a signer is a
public key as its config lists it: the parameter byte, then the key. The parameter byte fixes the size of both the key
and the signature, so a signature's size is checked from its entry alone.
"""

from dataclasses import dataclass

from ..ckb import rpc_json, scripts
from ..ckb.hashing import blake160, hasher
from ..ckb.merkle import TransactionProof
from ..ckb.molecule import Header, RawTransaction, Transaction
from ..ckb.rpc_json import JsonShapeError, fmt_bytes, parse_bytes

VERSION = "0x1"
TOP_LEVEL = ("context", "headers", "inclusion_proofs", "multisig_configs", "signatures", "transaction", "version")
KEY_HASH_SIZE = 20
SECP256K1_SIGNATURE_SIZE = 65


class SchemaError(ValueError):
    def __init__(self, check_id: str, detail: str):
        super().__init__(detail)
        self.check_id = check_id


@dataclass(frozen=True, slots=True)
class MultisigConfig:
    require_first_n: int
    threshold: int
    public_key_hashes: tuple[bytes, ...]

    @property
    def members(self) -> tuple[bytes, ...]:
        return self.public_key_hashes

    def script(self) -> bytes:
        """S || R || M || N || the N key hashes, with S = 0
        (https://github.com/nervosnetwork/ckb-system-scripts/blob/72eb92fca090700dcb398cd8cad8fbd8bad40355/c/secp256k1_blake160_multisig_all.c#L13-L28)."""
        n = len(self.public_key_hashes)
        return bytes([0, self.require_first_n, self.threshold, n]) + b"".join(self.public_key_hashes)

    def key(self) -> bytes:
        return blake160(self.script())


@dataclass(frozen=True, slots=True)
class SlhDsaConfig:
    """The quantum-resistant lock's config; each public key has its parameter byte before it."""

    require_first_n: int
    threshold: int
    public_keys: tuple[bytes, ...]

    @property
    def members(self) -> tuple[bytes, ...]:
        return self.public_keys

    def script(self) -> bytes:
        """S || R || M || N || the N public keys, with S = 0x80
        (https://github.com/nervosnetwork/quantum-resistant-lock-script/blob/a4c988a3ca2165581469b440f99aa4c8835abe35/contracts/c-sphincs-all-in-one-lock/ckb-sphincsplus-root-lock.c#L145-L177)."""
        return bytes([0x80, self.require_first_n, self.threshold, len(self.public_keys)]) + b"".join(self.public_keys)

    def key(self) -> bytes:
        h = hasher(b"ckb-sphincs+-sct")
        h.update(self.script())
        return h.digest()


Config = MultisigConfig | SlhDsaConfig


@dataclass(frozen=True, slots=True)
class Sheet:
    transaction: Transaction
    context: dict[bytes, RawTransaction]
    headers: dict[bytes, Header]
    inclusion_proofs: dict[bytes, TransactionProof]
    multisig_configs: dict[bytes, Config]
    signatures: dict[bytes, dict[bytes, bytes]]


def _map(value, check_id: str, name: str, key_size: int, parse_value) -> dict:
    if not isinstance(value, dict):
        raise SchemaError(check_id, f"{name} must be an object")
    out = {}
    for k, v in value.items():
        try:
            out[parse_bytes(k, f"{name} key", key_size)] = parse_value(v, f"{name}[{k}]")
        except JsonShapeError as e:
            raise SchemaError(check_id, str(e)) from e
    return out


def signature_size(signer: bytes) -> int | None:
    """The size of a signature filed under `signer`, or None when no signer has that form."""
    if len(signer) == KEY_HASH_SIZE:
        return SECP256K1_SIGNATURE_SIZE
    ps = scripts.SLH_DSA_SETS.get(signer[0]) if signer else None
    return ps.signature_size if ps is not None and len(signer) == 1 + ps.public_key_size else None


def _key_hash(v, path: str) -> bytes:
    return parse_bytes(v, path, KEY_HASH_SIZE)


def _public_key(v, path: str) -> bytes:
    b = parse_bytes(v, path)
    if len(b) == KEY_HASH_SIZE or signature_size(b) is None:
        raise JsonShapeError(path, "must be a parameter byte and a public key of its size")
    return b


def _config(v, path: str, members: str, parse_member, config: type) -> Config:
    v = rpc_json.expect_object(v, path, (members, "require_first_n", "threshold"))
    for f in ("require_first_n", "threshold"):
        if type(v[f]) is not int or not 0 <= v[f] <= 255:
            raise JsonShapeError(f"{path}.{f}", "must be an integer from 0 to 255")
    keys = rpc_json.expect_list(v[members], f"{path}.{members}")
    parsed = tuple(parse_member(k, f"{path}.{members}[{i}]") for i, k in enumerate(keys))
    return config(v["require_first_n"], v["threshold"], parsed)


def config_from_json(v, path: str) -> MultisigConfig:
    return _config(v, path, "public_key_hashes", _key_hash, MultisigConfig)


def slh_dsa_config_from_json(v, path: str) -> SlhDsaConfig:
    return _config(v, path, "public_keys", _public_key, SlhDsaConfig)


def _configs(value) -> dict[bytes, Config]:
    """20-byte keys hold configs of key hashes, and 32-byte keys the quantum-resistant lock's."""
    check, name = "schema.multisig-configs", "multisig_configs"
    slh_dsa = {k: v for k, v in value.items() if len(k) == 2 + 2 * 32} if isinstance(value, dict) else {}
    others = {k: v for k, v in value.items() if k not in slh_dsa} if slh_dsa else value
    return _map(others, check, name, 20, config_from_json) | _map(slh_dsa, check, name, 32, slh_dsa_config_from_json)


def _signers(v, path: str) -> dict[bytes, bytes]:
    if not isinstance(v, dict) or not v:
        raise JsonShapeError(path, "must be a non-empty object")
    out = {}
    for k, s in v.items():
        signer = parse_bytes(k, f"{path} key")
        size = signature_size(signer)
        if size is None:
            raise JsonShapeError(f"{path} key", "must be 20 bytes, or a parameter byte and a public key of its size")
        out[signer] = parse_bytes(s, f"{path}[{k}]", size)
    return out


def from_json(value) -> Sheet:
    if not isinstance(value, dict) or set(value) != set(TOP_LEVEL):
        raise SchemaError("schema.fields", f"the file must have exactly the fields {list(TOP_LEVEL)}")
    if value["version"] != VERSION:
        raise SchemaError("schema.version", f"version {value['version']!r} isn't {VERSION!r}")
    try:
        transaction = rpc_json.transaction_from(value["transaction"], "transaction")
    except JsonShapeError as e:
        raise SchemaError("schema.transaction", str(e)) from e
    return Sheet(
        transaction,
        _map(value["context"], "schema.context", "context", 32, rpc_json.raw_transaction_from),
        _map(value["headers"], "schema.headers", "headers", 32, rpc_json.header_from),
        _map(value["inclusion_proofs"], "schema.inclusion-proofs", "inclusion_proofs", 32, rpc_json.proof_from),
        _configs(value["multisig_configs"]),
        _map(value["signatures"], "schema.signatures", "signatures", 32, _signers),
    )


def config_to_json(c: Config) -> dict:
    return {
        "public_keys" if isinstance(c, SlhDsaConfig) else "public_key_hashes": [fmt_bytes(k) for k in c.members],
        "require_first_n": c.require_first_n,
        "threshold": c.threshold,
    }


def to_json(sheet: Sheet) -> dict:
    return {
        "version": VERSION,
        "transaction": rpc_json.transaction_to(sheet.transaction),
        "context": {fmt_bytes(h): rpc_json.raw_transaction_to(t) for h, t in sheet.context.items()},
        "headers": {fmt_bytes(h): rpc_json.header_to(x) for h, x in sheet.headers.items()},
        "inclusion_proofs": {fmt_bytes(h): rpc_json.proof_to(p) for h, p in sheet.inclusion_proofs.items()},
        "multisig_configs": {fmt_bytes(k): config_to_json(c) for k, c in sheet.multisig_configs.items()},
        "signatures": {
            fmt_bytes(g): {fmt_bytes(k): fmt_bytes(s) for k, s in entries.items()}
            for g, entries in sheet.signatures.items()
            if entries
        },
    }
