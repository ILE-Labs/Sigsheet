"""SLH-DSA against OpenSSL for every parameter set, and what a changed signature, message or key does."""

import hashlib
import pathlib
import unittest

from sigsheet_vectors.ckb import slh_dsa
from sigsheet_vectors.sigsheet import canonical

ROOT = pathlib.Path(__file__).resolve().parents[2] / "vectors"
MESSAGE = bytes(range(32))
# For each parameter set, from OpenSSL 3.5.5: the public key of the seeds 0x00, 0x01, 0x02 and so on, and the SHA-256 of
# the signature over MESSAGE. The seeds as hex and MESSAGE in the file `message`:
#   openssl genpkey -algorithm SLH-DSA-SHA2-128f -pkeyopt hexseed:<seeds> -out key.pem
#   openssl pkeyutl -sign -inkey key.pem -rawin -in message -pkeyopt deterministic:1 -out signature
OPENSSL = {
    "SLH-DSA-SHA2-128f": (
        "202122232425262728292a2b2c2d2e2f3b56e816847f000386aeec2e2bb9e1b5",
        "2252f4aa998ad71c0912d3c2730b6093973c44a74f8b8fc53d77fa888301e012",
    ),
    "SLH-DSA-SHA2-128s": (
        "202122232425262728292a2b2c2d2e2f990ce6298792b128846a8e4a3a68954c",
        "e0da2e10701e0dae0f6f9e9c228112a084613a32d2cd9912933ebc5fc4918697",
    ),
    "SLH-DSA-SHA2-192f": (
        "303132333435363738393a3b3c3d3e3f40414243444546479236ccebbb3a90ac2452dd89de49dab1340ec02419a2870e",
        "1998d7b9636132177a3233bf08c4fbfd420d215c644dcc35e44a15ba9b97b669",
    ),
    "SLH-DSA-SHA2-192s": (
        "303132333435363738393a3b3c3d3e3f4041424344454647b6f282ce116ff59bce2d9fc4a67c6031dabdce326c34f541",
        "c9daf2d09f8a3cdd41ba0ffbbffd8d461807c23cc00f234f6fa2be60f0512639",
    ),
    "SLH-DSA-SHA2-256f": (
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f42cffe64ddbd6731063752684df77c8b58c225dc6b491208916b654ea1393176",
        "989b32efcc6c6038b8452a87f5dff2274e47c898272d20ef6867cb103dd24356",
    ),
    "SLH-DSA-SHA2-256s": (
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5fda7163e601352515bc0f06f9f4f44be71a5a65ee9dca5575cf4a7b6d4a87d6e2",
        "44f06ef3283a4fb2808963d353cf7d8bc351a336d7cc86a3dbfec8b0207bc586",
    ),
    "SLH-DSA-SHAKE-128f": (
        "202122232425262728292a2b2c2d2e2fa90e4715b9a925c332801767fd786371",
        "90532f092afd4a7d95466a7bc5e78c7cbde6db9f0810c78beee218cba54a6dbe",
    ),
    "SLH-DSA-SHAKE-128s": (
        "202122232425262728292a2b2c2d2e2f89fd81fdbb5b94129b14761bdc6bf682",
        "84e3c87793b40ab14e190161fbd0fe7128b62978b5755087f8f5f8584af4c8ff",
    ),
    "SLH-DSA-SHAKE-192f": (
        "303132333435363738393a3b3c3d3e3f40414243444546473f01b06bebed020a459696868d115fe8507ded8dc08e825d",
        "87f18c367e2b2e19e5ebdb18cead65e0a4098f2b4da3c8493429d98f53fd2c93",
    ),
    "SLH-DSA-SHAKE-192s": (
        "303132333435363738393a3b3c3d3e3f4041424344454647eb247f955d8eca24a5860536c56b2c4d1e8d8e835eb27d2d",
        "98e5bee3534fa782191226024e703b7cdd89b67d5ecb87e315760b150e8bf369",
    ),
    "SLH-DSA-SHAKE-256f": (
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f818d7e76beef979b5bbf9161fdefa21bd0fe0bfe19157a5711a8de8a8f6878e6",
        "00bc05605e2dbf0625ce07029d53597d07122338905dc61b85be86b30ad4439e",
    ),
    "SLH-DSA-SHAKE-256s": (
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f27ea444dbc8ca9c169fd484b9e977eb77a4f233550757e025cf180ede7e8839f",
        "c1ad17d96ac31eb814fc2ea35add144f4284087b276d2cb7e72f2bc8f7d2f922",
    ),
}


class SlhDsaTest(unittest.TestCase):
    def test_every_parameter_set_gives_openssls_key_and_signature(self):
        self.assertEqual(set(OPENSSL), set(slh_dsa.PARAMETER_SETS))
        for name, (public_key, digest) in OPENSSL.items():
            ps = slh_dsa.PARAMETER_SETS[name]
            private, public = slh_dsa.keygen(ps, bytes(range(3 * ps.n)))
            signature = slh_dsa.sign(ps, private, MESSAGE)
            self.assertEqual(public.hex(), public_key, name)
            self.assertEqual(hashlib.sha256(signature).hexdigest(), digest, name)
            self.assertTrue(slh_dsa.verify(ps, public, MESSAGE, signature), name)

    def test_the_sizes(self):
        for family in ("SHA2", "SHAKE"):
            for size, key, signature in (
                ("128f", 32, 17088),
                ("128s", 32, 7856),
                ("192f", 48, 35664),
                ("192s", 48, 16224),
                ("256f", 64, 49856),
                ("256s", 64, 29792),
            ):
                ps = slh_dsa.PARAMETER_SETS[f"SLH-DSA-{family}-{size}"]
                self.assertEqual((ps.public_key_size, ps.signature_size), (key, signature))

    def test_a_fast_set_signs_with_randomness(self):
        ps = slh_dsa.PARAMETER_SETS["SLH-DSA-SHAKE-128f"]
        private, public = slh_dsa.keygen(ps, bytes(48))
        one, two = (slh_dsa.sign(ps, private, MESSAGE, bytes([i]) * 16) for i in (1, 2))
        self.assertNotEqual(one, two)
        self.assertTrue(slh_dsa.verify(ps, public, MESSAGE, one) and slh_dsa.verify(ps, public, MESSAGE, two))
        with self.assertRaises(ValueError):
            slh_dsa.keygen(ps, bytes(47))


class RecordedSignatureTest(unittest.TestCase):
    """A signature of the recorded testnet payment, which the chain accepted."""

    def setUp(self):
        inp = canonical.check((ROOT / "cases/slh-dsa-2of3-testnet/input.json").read_bytes())
        (self.message,) = (bytes.fromhex(m[2:]) for m in inp["recorded"]["messages"].values())
        self.entries = [(bytes.fromhex(e["signer"][4:]), bytes.fromhex(e["signature"][2:])) for e in inp["signatures"]]
        self.set = slh_dsa.PARAMETER_SETS["SLH-DSA-SHA2-128s"]

    def verify(self, *args) -> bool:
        return slh_dsa.verify(self.set, *args)

    def test_it_verifies(self):
        for key, signature in self.entries:
            self.assertTrue(self.verify(key, self.message, signature))

    def test_a_change_anywhere_fails(self):
        key, signature = self.entries[0]
        fors = self.set.n * (1 + self.set.k * (1 + self.set.a))
        for i in (0, self.set.n, fors - 1, fors, len(signature) - 1):
            changed = bytearray(signature)
            changed[i] ^= 1
            self.assertFalse(self.verify(key, self.message, bytes(changed)), i)
        self.assertFalse(self.verify(key, self.message[:-1] + bytes([self.message[-1] ^ 1]), signature))
        for i in (0, 31):
            changed = bytearray(key)
            changed[i] ^= 1
            self.assertFalse(self.verify(bytes(changed), self.message, signature), i)

    def test_another_signer_set_or_size_fails(self):
        (key, signature), (other, _) = self.entries
        self.assertFalse(self.verify(other, self.message, signature))
        shake = slh_dsa.PARAMETER_SETS["SLH-DSA-SHAKE-128s"]
        self.assertFalse(slh_dsa.verify(shake, key, self.message, signature))
        self.assertFalse(self.verify(key, self.message, signature[:-1]))
        self.assertFalse(self.verify(key, self.message, signature + b"\x00"))
        self.assertFalse(self.verify(key + b"\x00", self.message, signature))


if __name__ == "__main__":
    unittest.main()
