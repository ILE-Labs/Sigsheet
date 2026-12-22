"""The seven fields, to and from the parsed value, on every vector file."""

import pathlib
import unittest

from sigsheet_vectors.sigsheet import canonical, schema

ROOT = pathlib.Path(__file__).resolve().parents[2] / "vectors"


class SchemaTest(unittest.TestCase):
    def test_every_vector_file_round_trips(self):
        files = (
            sorted(ROOT.glob("cases/*/file.json"))
            + sorted(ROOT.glob("cases/*/merged.json"))
            + sorted(ROOT.glob("cases/*/partial/*.json"))
        )
        self.assertGreater(len(files), 50)
        for path in files:
            data = path.read_bytes()
            self.assertEqual(canonical.encode(schema.to_json(schema.from_json(canonical.check(data)))), data, path)

    def test_the_fields_are_exactly_seven(self):
        self.assertEqual(len(schema.TOP_LEVEL), 7)
        v = canonical.check((ROOT / "cases/S1-genesis-2of3/file.json").read_bytes())
        self.assertEqual(sorted(v), sorted(schema.TOP_LEVEL))

    def test_config_script_and_key(self):
        c = schema.MultisigConfig(1, 2, (b"\x11" * 20, b"\x22" * 20, b"\x33" * 20))
        self.assertEqual(c.script(), bytes([0, 1, 2, 3]) + b"\x11" * 20 + b"\x22" * 20 + b"\x33" * 20)
        self.assertEqual(len(c.key()), 20)

    def test_an_slh_dsa_config_hashes_to_the_lock_args(self):
        v = canonical.check((ROOT / "cases/slh-dsa-2of3-testnet/file.json").read_bytes())
        ((key, c),) = schema.from_json(v).multisig_configs.items()
        self.assertEqual(c.script(), bytes([0x80, 0, 2, 3]) + b"".join(c.public_keys))
        self.assertEqual(c.key(), key)
        (previous,) = v["context"].values()
        self.assertEqual("0x" + key.hex(), previous["outputs"][0]["lock"]["args"])

    def test_the_signature_size_follows_the_signer(self):
        self.assertEqual(schema.signature_size(bytes(20)), 65)
        self.assertEqual(schema.signature_size(b"\x62" + bytes(32)), 7856)
        self.assertEqual(schema.signature_size(b"\x68" + bytes(64)), 49856)
        # No signer: no parameter set, a marked signature, another set's key size, a key without its parameter byte.
        for signer in (
            b"",
            b"\x5e" + bytes(32),
            b"\x78" + bytes(64),
            b"\x63" + bytes(32),
            b"\x68" + bytes(32),
            bytes(32),
        ):
            self.assertIsNone(schema.signature_size(signer))


if __name__ == "__main__":
    unittest.main()
