"""What a signer is shown: each lock's balance, tokens and the type warning, labels, the since rule, the network."""

import pathlib
import random
import unittest

from sigsheet_vectors import author
from sigsheet_vectors.author import CKB
from sigsheet_vectors.ckb import molecule, rpc_json, scripts
from sigsheet_vectors.sigsheet import canonical, reader, show, signatures

ROOT = pathlib.Path(__file__).resolve().parents[2] / "vectors"
TOKEN = author._script(author.XUDT_CODE_HASH, "data1", b"\x11" * 32)
OTHER_TYPE = author._script(b"\x22" * 32, "data1", b"")
SEED = 20261222


def view_of(data: bytes) -> dict:
    accepted = reader.read(data, development_chain=True)
    return show.view(accepted, signatures.verify(accepted))


def view(path: str) -> dict:
    return view_of((ROOT / path).read_bytes())


def units(n: int) -> str:
    return "0x" + n.to_bytes(16, "little").hex()


def cell(owner: str, ckb: float, type_: dict | None = None, data: str = "0x") -> tuple[dict, str]:
    """A cell of a single-key lock named by one letter: V a vault, P its payee, T a thief, C an honest co-payer."""
    lock = author._script(scripts.SINGLE_KEY_CODE_HASH, "type", owner.encode() * 20)
    return author._cell(round(ckb * CKB), lock, type_), data


def payment(spent: list[tuple], outputs: list[tuple]) -> dict:
    """What a payment shows, from `cell`'s arguments for each cell spent and created."""
    created = [cell(*c) for c in outputs]
    value = author._synthetic([cell(*c) for c in spent], [o for o, _ in created], [], [])
    value["transaction"]["outputs_data"] = [d for _, d in created]
    accepted = author._accepted(value)
    return show.view(accepted, signatures.verify(accepted))


def labels(v: dict) -> list[tuple[str, float | None]]:
    """Each output's label, and how much more CKB its lock gets than it puts in."""
    return [(o["label"], None if o["capacity_gain"] is None else int(o["capacity_gain"]) / CKB) for o in v["outputs"]]


def balance(v: dict, group: int) -> list[tuple]:
    """A lock group's lines: the asset, whether it is under a type script, in, out."""
    lines = v["groups"][group]["balance"]
    for line in lines:
        assert int(line["difference"]) == int(line["out"]) - int(line["in"])
    return [(line["asset"], line["type_hash"] is not None, int(line["in"]), int(line["out"])) for line in lines]


class BalanceTest(unittest.TestCase):
    def test_a_thief_s_small_input_doesn_t_make_a_payment_change(self):
        v = payment([("V", 1_000_000), ("T", 100)], [("T", 999_900), ("V", 199.999)])
        self.assertEqual(labels(v), [("payment", 999_800), ("back to the lock of input 0", None)])
        self.assertEqual(balance(v, 0), [("CKB", False, 1_000_000 * CKB, 19_999_900_000)])
        self.assertEqual(balance(v, 1), [("CKB", False, 100 * CKB, 999_900 * CKB)])

    def test_a_gain_split_over_inputs_and_outputs_is_a_payment(self):
        v = payment(
            [("V", 1000), ("T", 200), ("S", 100), ("T", 200)],
            [("T", 300), ("T", 300), ("T", 300, OTHER_TYPE), ("S", 100), ("P", 99.999), ("V", 400)],
        )
        self.assertEqual(
            labels(v),
            [("payment", 500)] * 3
            + [("back to the lock of input 2", None), ("payment", None), ("back to the lock of input 0", None)],
        )
        v = payment([("V", 1000), ("T", 100)], [("T", 100), ("T", 0.00000001), ("V", 999)])
        self.assertEqual([o["capacity_gain"] for o in v["outputs"]], ["1", "1", None])

    def test_an_honest_co_payer_s_change_is_change(self):
        v = payment([("V", 1000), ("C", 500)], [("P", 600), ("V", 600), ("C", 200), ("C", 99.999)])
        self.assertEqual(
            labels(v),
            [("payment", None), ("back to the lock of input 0", None)] + [("back to the lock of input 1", None)] * 2,
        )
        v = payment([("V", 1000), ("C", 500)], [("P", 999.999), ("C", 500)])
        self.assertEqual(labels(v)[1], ("back to the lock of input 1", None))

    def test_ckb_under_a_type_script_has_its_own_line(self):
        # To the vault's own lock, but under a type script that may never let it go again.
        v = payment([("V", 1000)], [("V", 999.999, OTHER_TYPE)])
        self.assertEqual(labels(v), [("payment", None)])
        self.assertEqual(balance(v, 0), [("CKB", False, 1000 * CKB, 0), ("CKB", True, 0, 99_999_900_000)])
        # A cell with a type script this reader doesn't know leaves, and as much CKB comes back.
        v = payment([("V", 300, OTHER_TYPE), ("T", 400)], [("T", 300, OTHER_TYPE), ("V", 300), ("T", 99.999)])
        self.assertEqual(balance(v, 0), [("CKB", False, 0, 300 * CKB), ("CKB", True, 300 * CKB, 0)])

    def test_tokens_have_their_own_line(self):
        v = payment(
            [("V", 200, TOKEN, units(1000)), ("C", 500)],
            [("C", 200, TOKEN, units(400)), ("V", 200, TOKEN, units(600)), ("V", 100), ("C", 199.999)],
        )
        self.assertEqual(
            balance(v, 0),
            [("CKB", False, 0, 100 * CKB), ("CKB", True, 200 * CKB, 200 * CKB), ("xUDT", True, 1000, 600)],
        )
        self.assertEqual(
            balance(v, 1),
            [("CKB", False, 500 * CKB, 19_999_900_000), ("CKB", True, 0, 200 * CKB), ("xUDT", True, 0, 400)],
        )
        # The vault is paid 100 CKB for its tokens.
        self.assertEqual(
            labels(v),
            [("payment", None), ("payment", 100), ("payment", 100), ("back to the lock of input 1", None)],
        )

    def test_a_dao_withdrawal_beside_another_lock(self):
        def withdrawal(case: str, to_vault: int, to_other: int) -> dict:
            v = canonical.check((ROOT / "cases" / case / "file.json").read_bytes())
            funding = author._synthetic([cell("C", 100)], [], [], [])
            v["context"] |= funding["context"]
            tx = v["transaction"]
            tx["inputs"] += funding["transaction"]["inputs"]
            tx["witnesses"].append("0x")
            tx["outputs"][0]["capacity"] = hex(to_vault)
            tx["outputs"].append(cell("C", to_other / CKB)[0])
            tx["outputs_data"].append("0x")
            return view_of(canonical.encode(v))

        amount = 500_712_622_788
        v = withdrawal("dao-two-deposits", amount - 100_000, 100 * CKB)
        self.assertEqual(labels(v), [("back to the lock of input 0", None), ("back to the lock of input 2", None)])
        self.assertEqual(balance(v, 0), [("CKB", False, 0, amount - 100_000), ("CKB", True, amount, 0)])
        v = withdrawal("dao-two-deposits", amount - 700 * CKB, 800 * CKB)
        self.assertEqual(labels(v), [("back to the lock of input 0", None), ("payment", 700)])
        # Without a proof the interest isn't known, so the deposits count at their capacity.
        v = withdrawal("dao-two-deposits-no-proofs", amount - 100_000, 100 * CKB)
        self.assertEqual(
            labels(v), [("payment", (amount - 100_000 - 5000 * CKB) / CKB), ("back to the lock of input 2", None)]
        )

    def test_a_lock_that_every_input_has_gets_change(self):
        # With no proofs the deposits count at their capacity, less than what comes back.
        v = view("cases/dao-two-deposits-no-proofs/merged.json")
        self.assertEqual(labels(v), [("back to the lock of input 0", None)])
        value = canonical.check((ROOT / "cases/dao-two-deposits-no-proofs/file.json").read_bytes())
        value["transaction"]["outputs"][0]["type"] = OTHER_TYPE
        self.assertEqual(labels(view_of(canonical.encode(value))), [("payment", 7.12522788)])

    def test_every_loss_is_a_payment_or_the_fee(self):
        rng = random.Random(SEED)
        for _ in range(200):
            types = [None, None, None, OTHER_TYPE, TOKEN]
            spent = [(rng.choice("VTC"), rng.randint(1, 1000), rng.choice(types)) for _ in range(rng.randint(1, 5))]
            left = sum(c[1] for c in spent)
            outputs = []
            while left > 0 and len(outputs) < 6:
                ckb = min(left, rng.randint(1, 1000))
                outputs.append((rng.choice("VTCP"), ckb, rng.choice(types)))
                left -= ckb
            v = payment(spent, outputs)
            hashes = {i["lock"]["script"]["args"] for i in v["inputs"]}
            for g in v["groups"]:
                lock = v["inputs"][g["inputs"][0]]["lock"]["script"]
                gain = sum(int(line["difference"]) for line in g["balance"] if line["asset"] == "CKB")
                paid = sum(
                    int(o["capacity"]) for o in v["outputs"] if o["label"] == "payment" and o["lock"]["script"] != lock
                )
                self.assertLessEqual(-gain, paid + int(v["fee"]["shannons"]))
                own = [o for o in v["outputs"] if o["lock"]["script"] == lock]
                if gain > 0 and len(hashes) > 1:
                    self.assertEqual({(o["label"], o["capacity_gain"]) for o in own}, {("payment", str(gain))})
                else:
                    self.assertEqual({o["capacity_gain"] for o in own} - {None}, set())


class ShowTest(unittest.TestCase):
    def test_a_token_that_leaves(self):
        v = view("attacks/token-consumed/attack.json")
        self.assertEqual(v["inputs"][1]["token"]["kind"], "xUDT")
        self.assertEqual(v["inputs"][1]["token"]["amount"], "1000000")
        (warning,) = v["warnings"]
        self.assertEqual((warning["id"], warning["input"], warning["token"]["amount"]), ("type-leaves", 1, "1000000"))
        self.assertEqual(v["tokens"][0]["in"], "1000000")
        self.assertEqual(v["tokens"][0]["out"], "0")
        self.assertEqual(v["outputs"][0]["label"], "back to the lock of input 0")
        self.assertEqual(v["fee"]["shannons"], "100000")

    def test_labels(self):
        v = view("cases/S1-genesis-2of3/merged.json")
        self.assertEqual([o["label"] for o in v["outputs"]], ["payment", "back to the lock of input 0"])

    def test_the_quantum_resistant_lock_has_a_network_and_checks_no_since(self):
        v = canonical.check((ROOT / "cases/slh-dsa-2of3-testnet/file.json").read_bytes())
        v["transaction"]["inputs"][0]["since"] = "0x8000000000000001"
        accepted = reader.read(canonical.encode(v))
        shown = show.view(accepted, signatures.verify(accepted))
        self.assertEqual((shown["network"], [w["id"] for w in shown["warnings"]]), ("testnet", ["time-lock"]))
        self.assertEqual(shown["groups"][0]["members"], next(iter(v["multisig_configs"].values()))["public_keys"])

    def test_the_since_rule_by_deployment(self):
        self.assertIn(
            "since-rejected", [w["id"] for w in view("attacks/since-rejected-by-lock/attack.json")["warnings"]]
        )
        self.assertEqual([w["id"] for w in view("cases/S5-v2-since-in-args/merged.json")["warnings"]], ["time-lock"])
        self.assertFalse(show.since_accepted(0, 0x8000000000000001))
        self.assertTrue(show.since_accepted(0, 5))
        epoch = 0x20 << 56
        self.assertTrue(show.since_accepted(epoch | 10 | (1 << 24) | (2 << 40), epoch | 10 | (2 << 24) | (4 << 40)))
        self.assertFalse(show.since_accepted(epoch | 10 | (2 << 24) | (4 << 40), epoch | 10 | (1 << 24) | (3 << 40)))

    def test_every_since_is_shown(self):
        value = canonical.check((ROOT / "cases/S3-v2-2of3-two-inputs/file.json").read_bytes())
        epoch = 0x20 << 56
        for since, unit, relative, text in (
            (20_000_000, "block", False, "20000000"),
            (0x80 << 56 | 100, "block", True, "100"),
            (epoch | 1800 << 40 | 540 << 24 | 5000, "epoch", False, "5000 540/1800"),
            (0x80 << 56 | epoch | 180, "epoch", True, "180 0/0"),
            (0x40 << 56 | 1_924_992_000, "time", False, "1924992000"),
            (0xC0 << 56 | 3600, "time", True, "3600"),
            (0x60 << 56 | 1, "invalid", False, None),
            (0xE0 << 56 | 1, "invalid", True, None),
            (0x01 << 56, "invalid", False, None),
            (epoch | 2 << 40 | 2 << 24 | 5000, "invalid", False, None),
            (epoch | 2 << 24 | 5000, "invalid", False, None),
        ):
            value["transaction"]["inputs"][1]["since"] = hex(since)
            v = view_of(canonical.encode(value))
            self.assertEqual(
                [i["since"] for i in v["inputs"]], [None, {"unit": unit, "relative": relative, "value": text}]
            )
            self.assertEqual(v["warnings"], [{"id": "time-lock", "input": 1, "since": hex(since)}])

    def test_an_input_s_lock_tells_the_network(self):
        lock, config = author._multisig(
            (scripts.MAINNET_2024_CODE_HASH, "type"), [author.Key() for _ in range(3)], 0, 2
        )
        own_group, testnet = author._dep("0x" + "33" * 32, 0), author._dep("0x" + "44" * 32, 0)
        testnet["out_point"]["tx_hash"] = "0xf2013f123b2cb745e3fdf5c935a3925647496f88090503eef58332a9245b4172"
        for deps, network, warnings in (
            ([own_group], "mainnet", []),
            ([own_group, testnet], "unknown", [{"id": "network-conflict"}]),
        ):
            value = author._synthetic([(author._cell(100 * CKB, lock), "0x")], [cell("P", 99)[0]], deps, [config])
            accepted = author._accepted(value)
            v = show.view(accepted, signatures.verify(accepted))
            self.assertEqual((v["network"], v["warnings"]), (network, warnings))
            self.assertEqual(len(v["inputs"][0]["lock"]["addresses"]), 1 + len(warnings))

    def test_an_output_nobody_can_open(self):
        v = view("attacks/payment-nobody-can-open/attack.json")
        reasons = ("hash-type", "args-length", "network", "network", "args-length")
        self.assertEqual(v["warnings"], [{"id": "lock-form", "output": j, "reason": r} for j, r in enumerate(reasons)])

    def test_a_fee_too_low_or_too_high(self):
        def low_fee(case: str, fee: int, warning: str = "low-fee") -> list:
            value = canonical.check((ROOT / "cases" / case / "file.json").read_bytes())
            out = value["transaction"]["outputs"][0]
            now = int(view_of(canonical.encode(value))["fee"]["shannons"])
            out["capacity"] = hex(int(out["capacity"], 16) + now - fee)
            v = view_of(canonical.encode(value))
            self.assertEqual(v["fee"]["shannons"], str(fee))
            return [w for w in v["warnings"] if w["id"] == warning]

        for case in ("S7-multisig-plus-single-key", "slh-dsa-2of3-testnet"):
            data = (ROOT / "cases" / case / "final-tx.json").read_bytes()
            tx = rpc_json.transaction_from(canonical.check(data), "final")
            size = len(molecule.encode_transaction(tx)) + 4
            self.assertEqual(low_fee(case, size), [])
            for fee in (size - 1, 0, -1):
                self.assertEqual(low_fee(case, fee), [{"id": "low-fee", "needed": str(size)}])
        # A carried group's witness isn't known, so neither is the size.
        self.assertEqual(low_fee("unknown-lock-partial", 0), [])
        for case in ("S7-multisig-plus-single-key", "slh-dsa-2of3-testnet", "unknown-lock-partial"):
            self.assertEqual(low_fee(case, 10**8, "high-fee"), [])
            self.assertEqual(low_fee(case, 10**8 + 1, "high-fee"), [{"id": "high-fee"}])

    def test_interest_left_to_the_miner(self):
        def ids(case: str) -> list:
            v = view(f"cases/{case}/merged.json")
            return [v["fee"]["kind"], "high-fee" in [w["id"] for w in v["warnings"]]]

        self.assertEqual(ids("dao-cut-output"), ["exact", True])
        self.assertEqual(ids("dao-two-deposits"), ["exact", False])
        # "At most 4.6 CKB", all of it interest that no proof shows.
        self.assertEqual(ids("dao-two-deposits-no-proofs"), ["at most", False])

    def test_an_unknown_network_shows_both_address_forms(self):
        v = view("cases/S1-genesis-2of3/merged.json")
        self.assertEqual(v["network"], "unknown")
        self.assertEqual(sorted(v["inputs"][0]["lock"]["addresses"]), ["mainnet", "testnet"])
        v = view("cases/genesis-n12-m2-skip-10/merged.json")
        self.assertEqual(v["network"], "mainnet")
        self.assertEqual(sorted(v["inputs"][0]["lock"]["addresses"]), ["mainnet"])

    def test_the_view_is_in_the_canonical_domain(self):
        for path in sorted(ROOT.glob("cases/*/merged.json")):
            if (path.parent / "expected.json").exists():
                expected = canonical.check((path.parent / "expected.json").read_bytes())
                if expected["outcome"] == "accepted":
                    self.assertEqual(expected["shown"], view(str(path.relative_to(ROOT))))


if __name__ == "__main__":
    unittest.main()
