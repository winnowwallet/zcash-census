"""What scripts/sign, scripts/verify and scripts/keygen share.

The list is signed with Ed25519 over a tag and the file's exact bytes, and the signature is written beside the
file as `<file>.sig`:

    {"algorithm":"ed25519","publicKey":"<32 bytes hex>","signature":"<64 bytes hex>"}

The tag is this census's own, so a signature here is never a signature over the Bitcoin census's list, whose
tag is `winnow-census-peers-v1\\0` and whose signature file has the same form.

Signing is OpenSSL's (`openssl pkeyutl`, version 3 or later), so no code written here does arithmetic on the
secret. The key reaches OpenSSL on its standard input and is never written to disk. Every signature is then
checked with the pure-Python verifier a wallet build uses, before anything is written.
"""
import base64, json, os, pathlib, re, subprocess, sys, tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ed25519_verify  # noqa: E402

ALGORITHM = "ed25519"
DOMAIN = b"winnow-census-zcash-peers-v1\x00"
KEY_VARIABLE = "CENSUS_SIGNING_KEY"
# PKCS#8 for an Ed25519 private key is this prefix and the 32-byte seed (RFC 8410)
PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
MAX_SIGNATURE_FILE = 1024
# macOS's own `openssl` is LibreSSL, which has no Ed25519 here; Homebrew's is tried after the PATH's
CANDIDATES = ("openssl", "/opt/homebrew/opt/openssl@3/bin/openssl", "/usr/local/opt/openssl@3/bin/openssl",
              "/opt/homebrew/bin/openssl", "/usr/local/bin/openssl")


class Refused(Exception):
    pass


def signature_path(file):
    return pathlib.Path(str(file) + ".sig")


def find_openssl():
    """The first OpenSSL of version 3 or later: $OPENSSL if set (and then only that), else the usual places."""
    named = os.environ.get("OPENSSL")
    seen = []
    for candidate in ([named] if named else CANDIDATES):
        try:
            version = subprocess.run([candidate, "version"], capture_output=True, text=True, timeout=20).stdout.strip()
        except (OSError, subprocess.SubprocessError):
            continue
        match = re.match(r"OpenSSL (\d+)\.", version)
        if match and int(match.group(1)) >= 3:
            return candidate
        seen.append(f"{candidate} is {version or 'unknown'}")
    raise Refused("no OpenSSL of version 3 or later" + (" (" + "; ".join(seen) + ")" if seen else ""))


def _openssl(args, data):
    try:
        return subprocess.run([find_openssl(), *args], input=data, capture_output=True, check=True, timeout=60).stdout
    except subprocess.CalledProcessError as e:
        raise Refused(f"openssl {args[0]} failed: " + e.stderr.decode(errors="replace").strip()[:200])
    except (OSError, subprocess.SubprocessError) as e:
        raise Refused(f"openssl {args[0]} did not run: {e}")


def seed_from_environment(variable=KEY_VARIABLE):
    encoded = os.environ.get(variable, "")
    if not encoded:
        raise Refused(f"no secret in ${variable}")
    try:
        seed = base64.b64decode(encoded.strip(), validate=True)
    except ValueError:
        seed = b""
    if len(seed) != 32:
        raise Refused(f"${variable} is not a base64 32-byte Ed25519 secret")
    return seed


def sign_bytes(seed, message):
    """(public key, signature) for `message` under the 32-byte `seed`."""
    if len(seed) != 32:
        raise Refused("an Ed25519 secret is 32 bytes")
    if not message:
        raise Refused("nothing to sign")
    key = PKCS8_PREFIX + seed
    public = _openssl(["pkey", "-inform", "DER", "-in", "/dev/stdin", "-pubout", "-outform", "DER"], key)[-32:]
    with tempfile.TemporaryDirectory(prefix="census-sign-") as temp:
        body = pathlib.Path(temp) / "message"
        body.write_bytes(message)
        signature = _openssl(["pkeyutl", "-sign", "-keyform", "DER", "-inkey", "/dev/stdin", "-rawin", "-in", str(body)], key)
    if len(public) != 32 or len(signature) != 64 or not ed25519_verify.verify(public, message, signature):
        raise Refused("the signature OpenSSL made does not verify")
    return public, signature


def sign_file(file, variable=KEY_VARIABLE):
    payload = pathlib.Path(file).read_bytes()
    public, signature = sign_bytes(seed_from_environment(variable), DOMAIN + payload)
    record = {"algorithm": ALGORITHM, "publicKey": public.hex(), "signature": signature.hex()}
    signature_path(file).write_text(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
    return public.hex()


def read_public_key(text):
    """The key a `signing-public-key.txt` or a command line names: 64 hex digits, any case, blank space around."""
    key = text.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", key):
        raise Refused("a public key is 64 hex digits")
    return key


def verify_file(file, expected=None):
    """The public key the file is validly signed under; Refused otherwise. `expected` is the key it must be."""
    payload = pathlib.Path(file).read_bytes()
    try:
        raw = signature_path(file).read_bytes()
    except OSError:
        raise Refused("no signature file")
    if len(raw) > MAX_SIGNATURE_FILE:
        raise Refused("the signature file is malformed")
    try:
        record = json.loads(raw)
        public = bytes.fromhex(record["publicKey"])
        signature = bytes.fromhex(record["signature"])
        algorithm = record["algorithm"]
    except (ValueError, KeyError, TypeError):
        raise Refused("the signature file is malformed")
    if algorithm != ALGORITHM or len(public) != 32 or len(signature) != 64:
        raise Refused("the signature file is malformed")
    if expected is not None and read_public_key(expected) != public.hex():
        raise Refused(f"signed under {public.hex()}, not the expected key {read_public_key(expected)}")
    if not ed25519_verify.verify(public, DOMAIN + payload, signature):
        raise Refused("the signature does not verify")
    return public.hex()


def keygen():
    """A fresh secret in the form the Actions secret takes, and its public key."""
    der = _openssl(["genpkey", "-algorithm", "ed25519", "-outform", "DER"], None)
    if len(der) != 48 or not der.startswith(PKCS8_PREFIX):
        raise Refused("openssl did not return an Ed25519 key in the expected form")
    seed = der[-32:]
    public, _ = sign_bytes(seed, DOMAIN)
    return base64.b64encode(seed).decode(), public.hex()
