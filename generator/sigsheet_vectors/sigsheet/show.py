"""What a signer is shown: data derived from the checked file only, never a label the file declares.

- The network: "mainnet" or "testnet" when the cell deps include known ones, or an input has a lock, of that network
  only, else "unknown"; each lock is shown as its script with its address, both forms labelled when the network is
  unknown.
- Every input and output with its capacity, lock, type script, and the hash and size of its data, and an input's since
  when it isn't zero, decoded.
- Each lock group's balance: what its inputs put in, what the outputs with its lock get, and the difference, in CKB, in
  CKB under each type script and in each known token.
- An output with no type script and no data is "back to the lock of input i" when it has that input's lock and the lock
  gets no more CKB than it puts in, or when every input has that lock. Any other output is a payment, with how much more
  CKB its lock gets than it puts in when the lock is an input's.
- The amounts of known tokens (sUDT, xUDT) on each cell, and their totals in and out.
- The fee (`fee.py`).
- Each lock group: its kind, its members, who has signed and whether it is ready.
- Warnings: an input's type script that appears on no output (RFC 0022 L217: a type script runs when its cell is
  spent); a since the lock will reject, by each deployment's rule; a genesis group with N > 10, checked with a node
  when sent; a DAO input the DAO script will reject; a since that isn't zero; cell deps and input locks of both
  networks; an output to a lock with a known code hash in a form version 1 doesn't know (`scripts.wrong_form`); a fee
  below a node's default minimum for the finished transaction (`finished_size`), 1,000 shannons per 1,000 bytes
  (https://github.com/nervosnetwork/ckb/blob/2592ddf0502cd4adfe886db893cccc866db3c60f/resource/ckb.toml#L212); a fee
  above 1 CKB (`MAX_FEE`), without the interest that no proof shows.

The since rule (https://github.com/nervosnetwork/ckb-system-scripts/blob/72eb92fca090700dcb398cd8cad8fbd8bad40355/c/common.h#L91-L125):
the genesis and 2024 deployments always check the since, with 0 when the args are 20 bytes; v2 checks it only when
the args are 28 bytes (the last 8, little-endian). Every group input must then have the same flags byte and a value at
least the required one, compared as an epoch with a fraction when the flags byte is 0x20. The quantum-resistant lock
checks no since.
"""

from ..ckb import addresses, scripts
from ..ckb.dao import epoch_parts
from ..ckb.hashing import ckbhash
from ..ckb.molecule import Script, script_hash
from ..ckb.rpc_json import fmt_bytes, fmt_uint, script_to
from .fee import Fee, fee
from .finalize import finished_size, status
from .reader import Accepted, Group
from .signatures import Verified


def since_accepted(required: int, since: int) -> bool:
    flags, value = required >> 56, required & ((1 << 56) - 1)
    input_flags, input_value = since >> 56, since & ((1 << 56) - 1)
    if input_flags != flags:
        return False
    if flags == 0x20:
        an, ai, al = epoch_parts(input_value)
        bn, bi, bl = epoch_parts(value)
        return an > bn or (an == bn and ai * bl >= bi * al)
    return input_value >= value


def required_since(group: Group) -> int | None:
    """The since the group's lock checks, or None when it checks none."""
    args = group.lock.args
    if group.kind in (scripts.MULTISIG_GENESIS, scripts.MULTISIG_2024):
        return int.from_bytes(args[20:], "little") if len(args) == 28 else 0
    if group.kind == scripts.MULTISIG_V2 and len(args) == 28:
        return int.from_bytes(args[20:], "little")
    return None


def _token(output, data: bytes) -> dict | None:
    kind = scripts.token_kind(output.type)
    if kind is None:
        return None
    amount = str(int.from_bytes(data[:16], "little")) if len(data) >= 16 else None
    return {"kind": kind, "type_hash": fmt_bytes(script_hash(output.type)), "amount": amount}


def _lock(script: Script, network: str) -> dict:
    names = ("mainnet", "testnet") if network == "unknown" else (network,)
    return {"script": script_to(script), "addresses": {n: addresses.encode(script, n) for n in names}}


def _cell(index: int, output, data: bytes, network: str) -> dict:
    return {
        "index": index,
        "capacity": str(output.capacity),
        "lock": _lock(output.lock, network),
        "type": None if output.type is None else script_to(output.type),
        "data_hash": fmt_bytes(ckbhash(data)),
        "data_bytes": len(data),
        "token": _token(output, data),
    }


# The most ckb-cli sends a multisig transaction with, unless told otherwise
# (https://github.com/nervosnetwork/ckb-cli/blob/7d17138c551bec3ee37a09b9cd5e58b4a934e539/src/subcommands/tx.rs#L237-L242).
MAX_FEE = 100_000_000


def _amounts(accepted: Accepted, f: Fee) -> list[int]:
    """Each input's CKB: a DAO withdrawing input's amount when that is proven, and otherwise the capacity, the least it
    can be."""
    proven = {d.index: d.amount for d in f.dao_inputs if d.exact}
    return [proven.get(i, o.capacity) for i, (o, _) in enumerate(accepted.spent)]


def _balances(accepted: Accepted, amounts: list[int]) -> dict[Script, dict]:
    """For each input's lock: (type hash, asset) -> [what its inputs put in, what the outputs with that lock get]. CKB
    in cells with no type script, CKB under each type script and each known token's amount are counted apart."""
    raw = accepted.sheet.transaction.raw
    balances: dict[Script, dict] = {o.lock: {(b"", "CKB"): [0, 0]} for o, _ in accepted.spent}
    cells = [(0, o, d, amount) for (o, d), amount in zip(accepted.spent, amounts, strict=True)]
    cells += [(1, o, d, o.capacity) for o, d in zip(raw.outputs, raw.outputs_data, strict=True) if o.lock in balances]
    for side, output, data, capacity in cells:
        type_hash = b"" if output.type is None else script_hash(output.type)
        token = _token(output, data)
        balances[output.lock].setdefault((type_hash, "CKB"), [0, 0])[side] += capacity
        if token is not None and token["amount"] is not None:
            balances[output.lock].setdefault((type_hash, token["kind"]), [0, 0])[side] += int(token["amount"])
    return balances


def _balance_view(balance: dict) -> list[dict]:
    return [
        {
            "asset": asset,
            "type_hash": fmt_bytes(type_hash) if type_hash else None,
            "in": str(put_in),
            "out": str(gets),
            "difference": str(gets - put_in),
        }
        for (type_hash, asset), (put_in, gets) in sorted(balance.items())
    ]


def _since(since: int) -> dict | None:
    """A since that isn't zero, decoded (RFC 0017 L49-L73): a block number, an epoch as "number index/length", or a time
    in seconds (https://github.com/nervosnetwork/ckb/blob/2592ddf0502cd4adfe886db893cccc866db3c60f/verification/src/transaction_verifier.rs#L634);
    absolute, or relative to the block that holds the input's cell. A node refuses every other form (L108-L114),
    "invalid" here."""
    if since == 0:
        return None
    flags, value = since >> 56, since & (1 << 56) - 1
    unit = {0x00: "block", 0x20: "epoch", 0x40: "time"}.get(flags & 0x7F, "invalid")
    text = str(value)
    if unit == "epoch":
        number, index, length = epoch_parts(value)
        text = f"{number} {index}/{length}"
        if index >= length and (index, length) != (0, 0):
            unit = "invalid"
    return {"unit": unit, "relative": flags >= 0x80, "value": None if unit == "invalid" else text}


def _group_view(group: Group, st, verified: Verified) -> dict:
    if group.kind is None:
        return {
            "lock_hash": fmt_bytes(group.lock_hash),
            "kind": "carried",
            "code_hash": fmt_bytes(group.lock.code_hash),
            "hash_type": group.lock.hash_type,
            "inputs": list(group.inputs),
            "entries": len(verified.carried.get(group.lock_hash, {})),
        }
    view = {"lock_hash": fmt_bytes(group.lock_hash), "kind": group.kind, "inputs": list(group.inputs)}
    if group.kind == scripts.SINGLE_KEY:
        view["members"] = [fmt_bytes(group.lock.args)]
    else:
        c = group.config
        view["members"] = [fmt_bytes(k) for k in c.members]
        view["require_first_n"] = c.require_first_n
        view["threshold"] = c.threshold
    view["signed"] = list(st.signed)
    view["ready"] = st.ready
    return view


def view(accepted: Accepted, verified: Verified) -> dict:
    raw = accepted.sheet.transaction.raw
    input_locks = [o.lock for o, _ in accepted.spent]
    networks = scripts.networks(raw.cell_deps, input_locks)
    network = next(iter(networks)) if len(networks) == 1 else "unknown"
    inputs = [
        {**_cell(i, o, d, network), "since": _since(raw.inputs[i].since)} for i, (o, d) in enumerate(accepted.spent)
    ]
    f = fee(accepted)
    amounts = _amounts(accepted, f)
    balances = _balances(accepted, amounts)
    outputs = []
    for j, (o, d) in enumerate(zip(raw.outputs, raw.outputs_data, strict=True)):
        cell = _cell(j, o, d, network)
        balance = balances.get(o.lock, {})
        gain = sum(gets - put_in for (_, asset), (put_in, gets) in balance.items() if asset == "CKB")
        # A lock that every input has can take nothing from another one.
        back = o.lock in balances and o.type is None and d == b"" and (gain <= 0 or len(balances) == 1)
        cell["label"] = f"back to the lock of input {input_locks.index(o.lock)}" if back else "payment"
        cell["capacity_gain"] = str(gain) if gain > 0 and not back else None
        outputs.append(cell)

    totals: dict[str, dict] = {}
    for side, cells in (("in", inputs), ("out", outputs)):
        for cell in cells:
            t = cell["token"]
            if t is None or t["amount"] is None:
                continue
            entry = totals.setdefault(
                t["type_hash"], {"kind": t["kind"], "type_hash": t["type_hash"], "in": 0, "out": 0}
            )
            entry[side] += int(t["amount"])
    tokens = [{**e, "in": str(e["in"]), "out": str(e["out"])} for _, e in sorted(totals.items())]

    fee_view = {
        "kind": f.kind,
        "shannons": None if f.shannons is None else str(f.shannons),
        "dao_inputs": [
            {
                "input": d.index,
                "deposit_header": None if d.deposit_header is None else fmt_bytes(d.deposit_header),
                "withdraw_header": None if d.withdraw_header is None else fmt_bytes(d.withdraw_header),
                "amount": None if d.amount is None else str(d.amount),
                "exact": d.exact,
                "minimal_since": None if d.minimal_since is None else fmt_uint(d.minimal_since),
            }
            for d in f.dao_inputs
        ],
    }

    warnings = []
    output_types = [o.type for o in raw.outputs]
    for i, (o, _) in enumerate(accepted.spent):
        if o.type is not None and o.type not in output_types:
            warnings.append(
                {
                    "id": "type-leaves",
                    "input": i,
                    "type_hash": fmt_bytes(script_hash(o.type)),
                    "token": inputs[i]["token"],
                }
            )
    sts = status(accepted, verified)
    for h, group in accepted.groups.items():
        required = required_since(group)
        if required is not None:
            for i in group.inputs:
                since = raw.inputs[i].since
                if not since_accepted(required, since):
                    warnings.append(
                        {"id": "since-rejected", "group": fmt_bytes(h), "input": i, "since": fmt_uint(since)}
                    )
        if group.kind == scripts.MULTISIG_GENESIS and len(group.config.public_key_hashes) > 10:
            warnings.append({"id": "genesis-node-check", "group": fmt_bytes(h)})
    for d in f.dao_inputs:
        if d.problem:
            warnings.append({"id": "dao-rejected", "input": d.index, "reason": d.problem})
    for i, cell in enumerate(raw.inputs):
        if cell.since != 0:
            warnings.append({"id": "time-lock", "input": i, "since": fmt_uint(cell.since)})
    if len(networks) > 1:
        warnings.append({"id": "network-conflict"})
    for j, o in enumerate(raw.outputs):
        reason = scripts.wrong_form(o.lock, network)
        if reason is not None:
            warnings.append({"id": "lock-form", "output": j, "reason": reason})
    size = finished_size(accepted)
    if None not in (size, f.shannons) and f.shannons < size:
        warnings.append({"id": "low-fee", "needed": str(size)})
    if f.shannons is not None and sum(amounts) - sum(o.capacity for o in raw.outputs) > MAX_FEE:
        warnings.append({"id": "high-fee"})

    return {
        "network": network,
        "inputs": inputs,
        "outputs": outputs,
        "tokens": tokens,
        "fee": fee_view,
        "groups": [
            {**_group_view(g, sts[h], verified), "balance": _balance_view(balances[g.lock])}
            for h, g in accepted.groups.items()
        ],
        "warnings": warnings,
    }
