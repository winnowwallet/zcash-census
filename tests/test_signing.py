"""Signing and verifying (scripts/signing.py and the three commands over it): OpenSSL's signatures against
RFC 8032's, the round trip, each way a signature is refused, and that this census's tag is its own."""
import base64, json, os, pathlib, subprocess, sys, tempfile, unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import ed25519_verify, signing  # noqa: E402

# RFC 8032, section 7.1, tests 2 and 3 and the 1,023-byte test's key: (secret, public, message, signature)
RFC8032 = [
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
     "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
    ("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
     "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82",
     "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
     "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
]
SECRET = bytes(range(1, 33))
BITCOIN_DOMAIN = b"winnow-census-peers-v1\x00"


def command(name, *args, env=None):
    return subprocess.run([sys.executable, str(ROOT / "scripts" / name), *args], capture_output=True, text=True,
                          env=dict(os.environ, **(env or {})))


class Signing(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.peers = pathlib.Path(self.temp.name) / "peers.json"
        self.peers.write_text('{"chain":"zcash","date":"2026-12-05"}\n')
        self.sig = pathlib.Path(str(self.peers) + ".sig")
        self.env = {"CENSUS_SIGNING_KEY": base64.b64encode(SECRET).decode()}

    def tearDown(self):
        self.temp.cleanup()

    def test_openssl_signs_as_rfc_8032_says(self):
        for secret, public, message, signature in RFC8032:
            made = signing.sign_bytes(bytes.fromhex(secret), bytes.fromhex(message))
            self.assertEqual((made[0].hex(), made[1].hex()), (public, signature))

    def test_sign_then_verify(self):
        signed = command("sign", str(self.peers), env=self.env)
        self.assertEqual(signed.returncode, 0, signed.stderr)
        record = json.loads(self.sig.read_text())
        self.assertEqual(sorted(record), ["algorithm", "publicKey", "signature"])
        self.assertEqual(record["algorithm"], "ed25519")
        public = record["publicKey"]
        self.assertEqual(command("verify", str(self.peers)).returncode, 0)
        self.assertEqual(command("verify", "--public-key", public.upper(), str(self.peers)).returncode, 0)
        key_file = pathlib.Path(self.temp.name) / "key.txt"
        key_file.write_text(public + "\n")
        self.assertEqual(command("verify", "--public-key-file", str(key_file), str(self.peers)).returncode, 0)
        # what a wallet build does: the verifier alone, over the tag and the bytes
        message = signing.DOMAIN + self.peers.read_bytes()
        self.assertTrue(ed25519_verify.verify(bytes.fromhex(public), message, bytes.fromhex(record["signature"])))

    def test_the_tag_is_this_census_s_own(self):
        self.assertEqual(signing.DOMAIN, b"winnow-census-zcash-peers-v1\x00")
        self.assertEqual(command("sign", str(self.peers), env=self.env).returncode, 0)
        record = json.loads(self.sig.read_text())
        public, signature = bytes.fromhex(record["publicKey"]), bytes.fromhex(record["signature"])
        # the same file and signature, read as the Bitcoin census's list
        self.assertFalse(ed25519_verify.verify(public, BITCOIN_DOMAIN + self.peers.read_bytes(), signature))
        # and a signature made as the Bitcoin census makes one is not this list's
        _, theirs = signing.sign_bytes(SECRET, BITCOIN_DOMAIN + self.peers.read_bytes())
        self.sig.write_text(json.dumps({"algorithm": "ed25519", "publicKey": public.hex(), "signature": theirs.hex()}))
        self.assertNotEqual(command("verify", str(self.peers)).returncode, 0)

    def test_refusals_to_verify(self):
        self.assertEqual(command("sign", str(self.peers), env=self.env).returncode, 0)
        good = self.sig.read_text()
        record = json.loads(good)
        other = "00" * 32
        cases = {
            "one byte of the file changed": lambda: self.peers.write_text('{"chain":"zcash","date":"2026-12-06"}\n'),
            "no signature file": lambda: self.sig.unlink(),
            "not JSON": lambda: self.sig.write_text("signature"),
            "another algorithm": lambda: self.sig.write_text(json.dumps(dict(record, algorithm="ecdsa"))),
            "a short signature": lambda: self.sig.write_text(json.dumps(dict(record, signature=record["signature"][:-2]))),
            "a field missing": lambda: self.sig.write_text(json.dumps({"algorithm": "ed25519"})),
            "another key named": lambda: self.sig.write_text(json.dumps(dict(record, publicKey=other))),
            "an oversized file": lambda: self.sig.write_text(good + " " * 2000),
        }
        for name, spoil in cases.items():
            with self.subTest(name):
                self.peers.write_text('{"chain":"zcash","date":"2026-12-05"}\n')
                self.sig.write_text(good)
                spoil()
                result = command("verify", str(self.peers))
                self.assertEqual(result.returncode, 1, name)
                self.assertIn("verify:", result.stderr)
        self.peers.write_text('{"chain":"zcash","date":"2026-12-05"}\n')
        self.sig.write_text(good)
        # valid, but not under the key the caller holds
        wrong = command("verify", "--public-key", other, str(self.peers))
        self.assertEqual(wrong.returncode, 1)
        self.assertIn("not the expected key", wrong.stderr)
        self.assertEqual(command("verify", "--public-key", "abc", str(self.peers)).returncode, 1)

    def test_refusals_to_sign(self):
        for name, env in {"no secret": {"CENSUS_SIGNING_KEY": ""}, "not base64": {"CENSUS_SIGNING_KEY": "!!"},
                          "31 bytes": {"CENSUS_SIGNING_KEY": base64.b64encode(bytes(31)).decode()}}.items():
            with self.subTest(name):
                result = command("sign", str(self.peers), env=env)
                self.assertEqual(result.returncode, 1)
                self.assertFalse(self.sig.exists())
        missing = command("sign", str(self.peers.with_name("absent.json")), env=self.env)
        self.assertEqual(missing.returncode, 1)
        # the secret is never echoed
        signed = command("sign", str(self.peers), env=self.env)
        self.assertNotIn(self.env["CENSUS_SIGNING_KEY"], signed.stdout + signed.stderr + self.sig.read_text())

    def test_another_variable_can_hold_the_secret(self):
        result = command("sign", "--key-env", "OTHER_KEY", str(self.peers), env={"OTHER_KEY": self.env["CENSUS_SIGNING_KEY"],
                                                                                 "CENSUS_SIGNING_KEY": ""})
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_generated_key_signs(self):
        secret, public = signing.keygen()
        seed = base64.b64decode(secret, validate=True)
        self.assertEqual(len(seed), 32)
        made, signature = signing.sign_bytes(seed, b"census")
        self.assertEqual(made.hex(), public)
        self.assertTrue(ed25519_verify.verify(made, b"census", signature))
        self.assertNotEqual(signing.keygen()[0], secret)

    def test_keygen_does_not_replace_a_key(self):
        # run against a copy of the scripts, so that the repository's own key file is never touched
        copy = pathlib.Path(self.temp.name) / "repo"
        (copy / "scripts").mkdir(parents=True)
        for name in ("keygen", "signing.py", "ed25519_verify.py", "verify"):
            (copy / "scripts" / name).write_bytes((ROOT / "scripts" / name).read_bytes())
        run = lambda *args: subprocess.run([sys.executable, str(copy / "scripts" / "keygen"), *args], capture_output=True, text=True)
        first = run()
        self.assertEqual(first.returncode, 0, first.stderr)
        public = (copy / "signing-public-key.txt").read_text().strip()
        self.assertEqual(len(base64.b64decode(first.stdout.strip(), validate=True)), 32)
        self.assertEqual(first.stdout.count("\n"), 1)
        self.assertIn(public, first.stderr)
        self.assertNotIn(first.stdout.strip(), first.stderr)
        again = run()
        self.assertEqual(again.returncode, 1)
        self.assertEqual((copy / "signing-public-key.txt").read_text().strip(), public)
        self.assertEqual(run("--replace").returncode, 0)
        self.assertNotEqual((copy / "signing-public-key.txt").read_text().strip(), public)
        self.assertEqual(run("--everything").returncode, 1)


if __name__ == "__main__":
    unittest.main()
