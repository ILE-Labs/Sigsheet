"""Ready and finalize.

A multisig group is ready when its usable verified signers include the first R members and number at least M.
Finalize takes the first R members, then the lowest usable member positions, until it has M, and writes them in member
order after the multisig script: a lock of exactly 4 + 20N + 65M bytes
(https://github.com/nervosnetwork/ckb-system-scripts/blob/72eb92fca090700dcb398cd8cad8fbd8bad40355/c/secp256k1_blake160_multisig_all.c#L163-L189).
In a group of the genesis deployment, a position the genesis binary rejects isn't usable: position 10 when M <= 10,
and position 18 when M = 1 (measured for N up to 24, design record section 5.5). R <= M, so neither is ever a
required member. A single-key group is ready with its one signature, which is its 65-byte lock. A group of the
quantum-resistant lock is ready and takes its members by the same rule; `slh_dsa_lock` writes it. When groups of carried
kinds are present, finalize is partial: it writes the groups version 1 signs and leaves every other witness as it is.
"""

from dataclasses import dataclass

from ..ckb import scripts
from ..ckb.molecule import Transaction, encode_transaction
from .messages import first_witness
from .reader import Accepted, Group
from .schema import SECP256K1_SIGNATURE_SIZE, SlhDsaConfig, signature_size
from .signatures import Verified


class NotReady(Exception):
    pass


@dataclass(frozen=True, slots=True)
class GroupStatus:
    group: Group
    signed: tuple[int, ...]
    usable: tuple[int, ...]
    chosen: tuple[int, ...] | None

    @property
    def ready(self) -> bool:
        return self.chosen is not None


def genesis_skips(position: int, threshold: int) -> bool:
    return (position == 10 and threshold <= 10) or (position == 18 and threshold == 1)


def group_status(group: Group, verified: Verified) -> GroupStatus | None:
    """The status of a group version 1 signs; None for a carried group."""
    entries = verified.signatures.get(group.lock_hash, {})
    if group.kind is None:
        return None
    if group.kind == scripts.SINGLE_KEY:
        signed = (0,) if group.lock.args in entries else ()
        return GroupStatus(group, signed, signed, signed or None)
    keys = group.config.members
    signed = tuple(sorted(keys.index(k) for k in entries))
    usable = signed
    if group.kind == scripts.MULTISIG_GENESIS:
        usable = tuple(p for p in signed if not genesis_skips(p, group.config.threshold))
    r, m = group.config.require_first_n, group.config.threshold
    if not all(p in usable for p in range(r)) or len(usable) < m:
        return GroupStatus(group, signed, usable, None)
    chosen = tuple(range(r)) + tuple(p for p in usable if p >= r)[: m - r]
    return GroupStatus(group, signed, usable, chosen)


def slh_dsa_lock(config: SlhDsaConfig, signatures: dict[int, bytes]) -> bytes:
    """0x80 || R || M || N, then each member's parameter byte and public key in config order; a member at a position in
    `signatures` has the lowest bit of its parameter byte set and its signature after its key
    (https://github.com/nervosnetwork/quantum-resistant-lock-script/blob/a4c988a3ca2165581469b440f99aa4c8835abe35/contracts/c-sphincs-all-in-one-lock/ckb-sphincsplus-root-lock.c#L145-L214)."""
    out = config.script()[:4]
    for p, member in enumerate(config.public_keys):
        out += bytes([member[0] | (p in signatures)]) + member[1:] + signatures.get(p, b"")
    return out


def status(accepted: Accepted, verified: Verified) -> dict[bytes, GroupStatus | None]:
    return {h: group_status(g, verified) for h, g in accepted.groups.items()}


def finished_size(accepted: Accepted) -> int | None:
    """The bytes a node counts for the transaction once it is finished, whoever signs: each multisig group with the
    signatures of its first R members and the M - R largest of the others. A node counts the serialized transaction and
    the 4 bytes of its offset in a block (https://github.com/nervosnetwork/ckb/blob/2592ddf0502cd4adfe886db893cccc866db3c60f/util/gen-types/src/extension/serialized_size.rs#L33-L44).
    None when a group is carried: its witness isn't known."""
    tx = accepted.sheet.transaction
    witnesses = list(tx.witnesses)
    for group in accepted.groups.values():
        if group.kind is None:
            return None
        size = SECP256K1_SIGNATURE_SIZE
        if group.kind != scripts.SINGLE_KEY:
            r, m = group.config.require_first_n, group.config.threshold
            sizes = [signature_size(member) for member in group.config.members]
            size = len(group.config.script()) + sum(sizes[:r] + sorted(sizes[r:], reverse=True)[: m - r])
        first = group.inputs[0]
        witnesses[first] = first_witness(witnesses[first], bytes(size))
    return len(encode_transaction(Transaction(tx.raw, tuple(witnesses)))) + 4


def finalize(accepted: Accepted, verified: Verified) -> tuple[Transaction, bool]:
    """The final transaction, and whether it is partial (carried groups left as they are)."""
    tx = accepted.sheet.transaction
    witnesses = list(tx.witnesses)
    partial = False
    for h, st in status(accepted, verified).items():
        group = accepted.groups[h]
        if st is None:
            partial = True
            continue
        if not st.ready:
            raise NotReady(f"group 0x{h.hex()} isn't ready")
        entries = verified.signatures[h]
        if group.kind == scripts.SINGLE_KEY:
            lock = entries[group.lock.args]
        else:
            keys = group.config.members
            chosen = {p: entries[keys[p]] for p in st.chosen}
            if group.kind == scripts.MULTISIG_SLH_DSA:
                lock = slh_dsa_lock(group.config, chosen)
            else:
                lock = group.config.script() + b"".join(chosen.values())
        first = group.inputs[0]
        witnesses[first] = first_witness(witnesses[first], lock)
    return Transaction(tx.raw, tuple(witnesses)), partial
