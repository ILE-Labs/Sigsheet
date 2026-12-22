"""Ready and finalize: the genesis rule against the measured sets (XRT-1, XRTb-1), first R, partial finalize, the
finished transaction's size."""

import pathlib
import unittest

from sigsheet_vectors import author
from sigsheet_vectors.ckb import molecule, rpc_json, scripts
from sigsheet_vectors.sigsheet import canonical, finalize, reader, signatures
from sigsheet_vectors.sigsheet.finalize import genesis_skips
from sigsheet_vectors.sigsheet.schema import SlhDsaConfig

ROOT = pathlib.Path(__file__).resolve().parents[2] / "vectors"


def state(case: str):
    data = (ROOT / "cases" / case / "merged.json").read_bytes()
    accepted = reader.read(data, development_chain=True)
    return accepted, signatures.verify(accepted)


class GenesisRuleTest(unittest.TestCase):
    def test_the_skipped_positions(self):
        # A genesis set fails when position 10 signs with M <= 10, or position 18 with M = 1 (N up to 24).
        self.assertTrue(genesis_skips(10, 2))
        self.assertTrue(genesis_skips(10, 10))
        self.assertFalse(genesis_skips(10, 11))
        self.assertTrue(genesis_skips(18, 1))
        self.assertFalse(genesis_skips(18, 2))
        self.assertFalse(any(genesis_skips(p, m) for p in range(25) for m in range(1, 25) if p not in (10, 18)))

    def test_the_vectors(self):
        cases = {
            "genesis-n12-m2-skip-10": (5, 11),
            "genesis-n12-m11-r11": tuple(range(11)),
            "genesis-n12-m2-10-11-not-ready": None,
            "genesis-n20-m1-18-not-ready": None,
        }
        for case, chosen in cases.items():
            accepted, v = state(case)
            (st,) = finalize.status(accepted, v).values()
            self.assertEqual(st.chosen, chosen, case)

    def test_a_required_member_is_never_skipped(self):
        for m in range(1, 25):
            for r in range(m + 1):
                self.assertFalse(any(genesis_skips(p, m) for p in range(r)))

    def test_other_deployments_skip_nothing(self):
        accepted, v = state("S3-v2-2of3-two-inputs")
        (st,) = finalize.status(accepted, v).values()
        self.assertEqual(st.usable, st.signed)


class FinishedSizeTest(unittest.TestCase):
    def test_the_vectors(self):
        for path in sorted(ROOT.glob("cases/*/final-tx.json")):
            case = path.parent.name
            accepted, v = state(case)
            tx, partial = finalize.finalize(accepted, v)
            size, real = finalize.finished_size(accepted), len(molecule.encode_transaction(tx)) + 4
            if partial:
                self.assertIsNone(size, case)
            elif case == "slh-dsa-every-set":
                # Its members have keys of every set, and a member with a larger signature could have signed.
                self.assertEqual(size - real, 49_856 - 16_224)
            else:
                self.assertEqual(size, real, case)

    def test_the_required_members_then_the_largest_signatures(self):
        def size(r: int, m: int) -> int:
            keys = tuple(bytes([b]) + bytes(scripts.SLH_DSA_SETS[b].public_key_size) for b in (0x62, 0x66, 0x68))
            config = SlhDsaConfig(r, m, keys)
            lock = author._script(scripts.SLH_DSA_MAINNET_CODE_HASH, "type", config.key())
            value = author._synthetic([(author._cell(1, lock), "0x")], [author._cell(1, lock)], [], [config])
            return finalize.finished_size(author._accepted(value))

        without = size(1, 1) - 7_856
        for (r, m), signed in {
            (0, 1): 49_856,
            (0, 2): 49_856 + 16_224,
            (1, 2): 7_856 + 49_856,
            (2, 2): 7_856 + 16_224,
            (0, 3): 7_856 + 16_224 + 49_856,
        }.items():
            self.assertEqual(size(r, m), without + signed)


class FinalizeTest(unittest.TestCase):
    def test_first_r_is_required(self):
        accepted, v = state("S4N-v2-first-R-missing-required")
        (st,) = finalize.status(accepted, v).values()
        self.assertFalse(st.ready)
        with self.assertRaises(finalize.NotReady):
            finalize.finalize(accepted, v)

    def test_the_lock_is_exactly_4_plus_20n_plus_65m_bytes_in_member_order(self):
        accepted, v = state("R1-35-first-member-required")
        tx, partial = finalize.finalize(accepted, v)
        self.assertFalse(partial)
        (group,) = accepted.groups.values()
        c = group.config
        lock = molecule.decode_witness_args(tx.witnesses[group.inputs[0]]).lock
        self.assertEqual(len(lock), 4 + 20 * len(c.public_key_hashes) + 65 * c.threshold)
        (st,) = finalize.status(accepted, v).values()
        self.assertEqual(st.chosen, (0, 1, 2))

    def test_the_quantum_resistant_lock_takes_exactly_m_signatures_the_required_one_first(self):
        accepted, v = state("slh-dsa-every-set")
        group = next(g for g in accepted.groups.values() if g.kind == scripts.MULTISIG_SLH_DSA)
        st = finalize.status(accepted, v)[group.lock_hash]
        self.assertEqual((st.signed, st.usable, st.chosen), ((0, 1, 3), (0, 1, 3), (0, 1)))
        tx, partial = finalize.finalize(accepted, v)
        self.assertFalse(partial)
        entries, expected = v.signatures[group.lock_hash], bytes([0x80, 1, 2, 12])
        for p, key in enumerate(group.config.public_keys):
            expected += bytes([key[0] + (p < 2)]) + key[1:] + (entries[key] if p < 2 else b"")
        template = molecule.decode_witness_args(accepted.sheet.transaction.witnesses[0])
        w = molecule.decode_witness_args(tx.witnesses[0])
        self.assertEqual(w.lock, expected)
        self.assertEqual((w.input_type, w.output_type), (template.input_type, template.output_type))

    def test_partial_finalize_leaves_carried_witnesses(self):
        for case in ("unknown-lock-partial", "omnilock-multisig-carried"):
            accepted, v = state(case)
            tx, partial = finalize.finalize(accepted, v)
            self.assertTrue(partial)
            for g in accepted.groups.values():
                w = tx.witnesses[g.inputs[0]]
                self.assertEqual(w == accepted.sheet.transaction.witnesses[g.inputs[0]], g.kind is None, case)

    def test_final_transactions_equal_the_committed_ones(self):
        for folder in sorted(ROOT.glob("cases/*")):
            committed = canonical.check((folder / "input.json").read_bytes()).get("recorded", {}).get("committed")
            if committed and "witnesses" in committed:
                final = canonical.check((folder / "final-tx.json").read_bytes())
                self.assertEqual(final["witnesses"], committed["witnesses"], folder.name)
                tx = rpc_json.transaction_from(final, "final")
                self.assertEqual(rpc_json.fmt_bytes(molecule.transaction_hash(tx.raw)), committed["hash"])

    def test_a_single_key_group_is_ready_with_its_signature(self):
        accepted, v = state("S7-multisig-plus-single-key")
        sts = finalize.status(accepted, v)
        single = next(s for s in sts.values() if s and s.group.kind == scripts.SINGLE_KEY)
        self.assertTrue(single.ready)


if __name__ == "__main__":
    unittest.main()
