# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""scripts/verify-release.sh against releases made by the real manifest tool, and its use in action.yml."""

import hashlib
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
TAG = "v9.9.9"
ARCHIVE = "pipelock_9.9.9_linux_amd64.tar.gz"
IMAGE = "registry.vendor.example/team/pipelock"
DIGEST = "sha256:" + "a" * 64
OPENSSL = shutil.which("openssl")


def has(algorithm):
    listed = subprocess.run([OPENSSL, "list", "-signature-algorithms"], capture_output=True, text=True).stdout if OPENSSL else ""
    return algorithm.lower() in listed.lower()


PREVIEW_KEY = "ab" * 2592


@unittest.skipUnless(shutil.which("go") and shutil.which("jq") and has("ed25519"), "requires go, jq and OpenSSL 3")
class VerifyRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = pathlib.Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.tmp)
        cls.tool = cls.tmp / "tool"
        subprocess.run(["go", "build", "-o", cls.tool, "./cmd/pipelock-release-manifest"], cwd=ROOT, check=True)

    def run_tool(self, *args, stdin=""):
        done = subprocess.run([self.tool, *args], input=stdin, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return dict(line.split("=", 1) for line in done.stdout.splitlines() if "=" in line)

    def setUp(self):
        self.home = pathlib.Path(tempfile.mkdtemp(dir=self.tmp))
        self.dir = self.home / "release"
        self.dir.mkdir()
        # A checkout with its own keys, so the shipped files stay out of it.
        self.checkout = self.home / "checkout"
        for name in ("scripts", "internal/release", "cmd/pipelock-release-manifest"):
            (self.checkout / name).mkdir(parents=True)
        shutil.copy(ROOT / "scripts" / "verify-release.sh", self.checkout / "scripts")
        self.ed, self.pq, self.recovery = self.run_tool("-gen-key"), self.run_tool("-gen-mldsa-key"), self.run_tool("-gen-mldsa-key")
        (self.checkout / "scripts" / "public-keys.json").write_text(json.dumps({"release": [self.ed["public_hex"]]}))
        self.trust()
        self.revoke()
        self.executable = b"an executable"
        with tarfile.open(self.dir / ARCHIVE, "w:gz") as tar:
            info = tarfile.TarInfo("pipelock")
            info.size = len(self.executable)
            tar.addfile(info, io.BytesIO(self.executable))
        (self.dir / "other.txt").write_bytes(b"other")
        (self.dir / "checksums.txt").write_text("".join(
            f"{hashlib.sha256((self.dir / n).read_bytes()).hexdigest()}  {n}\n" for n in (ARCHIVE, "other.txt")))
        self.binary = self.home / "installed"
        self.binary.write_bytes(self.executable)
        self.publish()

    def trust(self, *keys):
        # The Go parser wants one Preview key beside the Stable ones.
        text = "".join(f"stable {k['public_hex']}  # note\n" for k in keys)
        if keys:
            text += f"preview {PREVIEW_KEY}\n"
        (self.checkout / "internal" / "release" / "mldsa_keys.txt").write_text("# keys\n" + text)

    def revoke(self, *ids):
        (self.checkout / "cmd" / "pipelock-release-manifest" / "revoked_keys.txt").write_text("# none\n" + "".join(i + " # x\n" for i in ids))

    def publish(self, *signers, tag=TAG, ed=None):
        ed = ed or self.ed
        for name in ("release.json", "release.json.sig", "release.json.mldsa"):
            (self.dir / name).unlink(missing_ok=True)
        self.run_tool("-dist", self.dir, "-tag", tag, "-commit", "c", "-signer-key-id", ed["public_hex"], "-oci", f"{IMAGE}@{DIGEST}")
        self.run_tool("-sign-only", "-dist", self.dir, "-private-key-stdin", stdin=ed["private_hex"])
        for key in signers:
            self.run_tool("-sign-mldsa", "-dist", self.dir, "-private-key-stdin", stdin=key["private_hex"])

    def check(self, *args, tag=TAG, **env):
        return subprocess.run([self.checkout / "scripts" / "verify-release.sh", "--tag", tag, "--dir", self.dir, *args],
                              capture_output=True, text=True, env={**os.environ, **env})

    def ok(self, *args, signatures="ed25519"):
        done = self.check(*args)
        self.assertEqual((done.returncode, done.stdout), (0, f"verified: {TAG}, signatures: {signatures}\n"), done.stderr)

    def refused(self, why, *args, code=1, **kwargs):
        done = self.check(*(args or ("--file", self.dir / ARCHIVE)), **kwargs)
        self.assertEqual((done.returncode, done.stdout), (code, ""), done.stderr)
        self.assertIn(why, done.stderr)

    def test_regular_expressions_work_on_macos(self):
        # macOS refuses a repeat count above 255, so the match always fails there.
        text = (ROOT / "scripts" / "verify-release.sh").read_text()
        counts = [int(n) for n in re.findall(r"\{(?:\d+,)?(\d+)\}", text)]
        self.assertTrue(counts)
        self.assertLessEqual(max(counts), 255)

    def test_every_kind_of_artifact(self):
        self.ok("--file", self.dir / ARCHIVE)
        self.ok("--file", self.dir / "other.txt")
        self.ok("--binary", self.binary)
        self.ok("--oci", f"{IMAGE}@{DIGEST}")
        self.binary.write_bytes(b"changed")
        self.refused("isn't an executable from", "--binary", self.binary)
        self.refused("isn't an artifact of", "--oci", f"{IMAGE}@sha256:{'b' * 64}")
        self.refused("isn't an artifact of", "--oci", f"{IMAGE}-init@{DIGEST}")
        self.run_tool("-dist", self.dir, "-tag", TAG, "-commit", "c", "-signer-key-id", self.ed["public_hex"])
        self.run_tool("-sign-only", "-dist", self.dir, "-private-key-stdin", stdin=self.ed["private_hex"])
        self.refused("doesn't list registry artifacts", "--oci", f"{IMAGE}@{DIGEST}", code=3)
        manifest = self.dir / "release.json"
        release = json.loads(manifest.read_text())
        for artifact in release["assets"]:
            artifact.pop("binary_sha256", None)
        manifest.write_text(json.dumps(release))
        self.run_tool("-sign-only", "-dist", self.dir, "-private-key-stdin", stdin=self.ed["private_hex"])
        self.refused("doesn't list executables", "--binary", self.binary, code=3)
        self.publish()
        (self.dir / "other.txt").write_bytes(b"changed")
        self.refused("isn't the file that was released", "--file", self.dir / "other.txt")
        self.refused("isn't part of", "--file", self.binary)
        self.refused("nothing to check", "--file", "")

    def test_what_the_signature_must_cover(self):
        text = (self.dir / "release.json").read_text()
        (self.dir / "release.json").write_text(text.replace("registry", "Registry", 1))
        self.refused("Ed25519 release signature is wrong")
        self.publish(tag="v9.9.8")
        self.refused("is for v9.9.8")
        self.publish()
        (self.dir / "checksums.txt").write_text((self.dir / "checksums.txt").read_text() + "\n")
        self.refused("checksums.txt isn't the one", "--file", self.dir / "other.txt")
        self.publish(ed=self.run_tool("-gen-key"))
        self.refused("doesn't trust")
        self.publish()
        (self.dir / "release.json.sig").write_text("x")
        self.refused("malformed")
        # Surrounding whitespace matches the updater. Whitespace inside the hex
        # does not: deleting it would verify a file encoding/hex refuses.
        self.publish()
        original = (self.dir / "release.json.sig").read_text()
        core = original.strip()
        (self.dir / "release.json.sig").write_text(" \t" + core + " \r\n")
        self.ok("--file", self.dir / ARCHIVE)
        mid = len("ed25519:") + 8
        (self.dir / "release.json.sig").write_text(core[:mid] + " " + core[mid:] + "\n")
        self.refused("malformed")
        (self.dir / "release.json.sig").write_text(core[:mid] + "\n" + core[mid:])
        self.refused("malformed")
        # Bash drops zero bytes, so it would never see this one.
        (self.dir / "release.json.sig").write_text(core[:mid] + "\0" + core[mid:])
        self.refused("malformed")
        # If tr fails inside plain_text, the check must fail closed rather than
        # treating wc's empty-stdin 0 as valid plain text.
        bad_bin = self.home / "bad-tr-bin"
        bad_bin.mkdir(exist_ok=True)
        bad_tr = bad_bin / "tr"
        bad_tr.write_text("#!/bin/sh\nexit 1\n")
        bad_tr.chmod(0o755)
        self.refused("is damaged", PATH=f"{bad_bin}:{os.environ['PATH']}")
        (self.dir / "release.json.sig").unlink()
        self.refused("missing")
        self.refused("Stable release tag", tag="v9.9.9-preview.1")

    def test_a_withdrawn_ed25519_key_is_refused(self):
        ed_id = "ed25519:" + hashlib.sha256(bytes.fromhex(self.ed["public_hex"])).hexdigest()
        self.revoke(ed_id)
        self.refused("withdrawn")
        self.revoke()
        # A missing revocation list must fail closed, never read as "not revoked".
        revoked_path = self.checkout / "cmd" / "pipelock-release-manifest" / "revoked_keys.txt"
        revoked_path.unlink()
        self.refused("revoked_keys.txt is missing or unreadable")
        # A malformed or duplicate revocation list must fail closed, never silently
        # skip an intended revocation.
        for bad, why in (
            (f"{ed_id} stray_note\n", "malformed key ID"),
            (f"{ed_id.upper()}\n", "malformed key ID"),
            ("<<<<<<< HEAD\n", "malformed key ID"),
            (f"{ed_id}\n{ed_id}\n", "repeated key ID"),
        ):
            revoked_path.write_text(bad)
            self.refused(why)
        # CRLF in revoked_keys.txt matches the Go parser and still revokes the key;
        # CR inside a key ID is malformed, matching Go.
        revoked_path.write_bytes(f"{ed_id}\r\n".encode())
        self.refused("withdrawn")
        revoked_path.write_bytes(f"{ed_id[:12]}\r{ed_id[12:]}\n".encode())
        self.refused("malformed key ID")
        # 256 is the manifest limit. One more is damage, not a longer list to apply.
        revoked_path.write_text("".join(f"ed25519:{i:064x}\n" for i in range(256)))
        self.ok("--file", self.dir / ARCHIVE)
        revoked_path.write_text("".join(f"ed25519:{i:064x}\n" for i in range(257)))
        self.refused("more than 256")

    def test_manifest_self_revocation_is_refused(self):
        # Publish a manifest whose revoked_keys includes the Ed25519 signer, signed
        # with the Ed25519 key (using openssl directly so the test does not depend on
        # the manifest tool allowing self-revocation).
        ed_id = "ed25519:" + hashlib.sha256(bytes.fromhex(self.ed["public_hex"])).hexdigest()
        manifest = json.loads((self.dir / "release.json").read_text())
        manifest["revoked_keys"] = [ed_id]
        (self.dir / "release.json").write_text(json.dumps(manifest) + "\n")
        pkcs8 = bytes.fromhex("302e020100300506032b657004220420" + self.ed["private_hex"])
        der_path = self.home / "ed_priv.der"
        der_path.write_bytes(pkcs8)
        msg_path = self.home / "msg"
        msg_path.write_bytes(b"Pipelock release manifest signature v1\n" + (self.dir / "release.json").read_bytes())
        sig_path = self.home / "sig.bin"
        subprocess.run([OPENSSL, "pkeyutl", "-sign", "-inkey", der_path, "-keyform", "DER", "-rawin", "-in", msg_path, "-out", sig_path], check=True)
        (self.dir / "release.json.sig").write_text("ed25519:" + sig_path.read_bytes().hex() + "\n")
        self.refused("withdrawn")

    def test_a_damaged_manifest_revocation_list_is_refused(self):
        # The signature covers the damaged list, so a checker that only tests
        # JSON types reports the release verified and skips the withdrawal.
        ed_id = "ed25519:" + hashlib.sha256(bytes.fromhex(self.ed["public_hex"])).hexdigest()
        other = "ed25519:" + "ab" * 32
        base = json.loads((self.dir / "release.json").read_text())

        def publish(value):
            self.sign_raw((json.dumps({**base, "revoked_keys": value}) + "\n").encode(), self.ed)

        publish([other])
        self.ok("--file", self.dir / ARCHIVE)
        publish([])
        self.ok("--file", self.dir / ARCHIVE)
        publish(None)
        self.ok("--file", self.dir / ARCHIVE)
        publish(["ed25519:" + f"{i:064x}" for i in range(256)])
        self.ok("--file", self.dir / ARCHIVE)
        for bad in (
            False,
            [ed_id + " "],
            [ed_id.upper()],
            [ed_id + "\n"],
            ["not-a-key"],
            [other, other],
            ["ed25519:" + f"{i:064x}" for i in range(257)],
            [1],
        ):
            publish(bad)
            self.refused("malformed revoked_keys")

    def sign_raw(self, raw, key):
        """Sign bytes the manifest tool would refuse to write."""
        (self.dir / "release.json").write_bytes(raw)
        der, msg, sig = self.home / "ed_priv.der", self.home / "msg", self.home / "sig.bin"
        der.write_bytes(bytes.fromhex("302e020100300506032b657004220420" + key["private_hex"]))
        msg.write_bytes(b"Pipelock release manifest signature v1\n" + raw)
        subprocess.run([OPENSSL, "pkeyutl", "-sign", "-inkey", der, "-keyform", "DER", "-rawin", "-in", msg, "-out", sig], check=True)
        (self.dir / "release.json.sig").write_text("ed25519:" + sig.read_bytes().hex() + "\n")

    def test_wrong_json_types_are_refused(self):
        base = json.loads((self.dir / "release.json").read_text())
        ed_id = "ed25519:" + hashlib.sha256(bytes.fromhex(self.ed["public_hex"])).hexdigest()
        for bad in (
            {"assets": None},
            {"assets": {"x": base["assets"][0]}},
            {"assets": ["x"]},
            {"oci": {"k": {}}},
            # jq's // treats false as empty, so a boolean must not pass as "no oci list".
            {"oci": False},
            {"oci": True},
            {"oci": 0},
            {"oci": "x"},
            {"oci": ["x"]},
            {"oci": [None]},
        ):
            self.sign_raw(json.dumps({**base, **bad}).encode(), self.ed)
            self.refused("malformed assets or oci")
        # A concatenated second JSON object must not mask self-revocation or
        # malformed fields in the first object (jq -e inspects only the last).
        doc1 = {**base, "revoked_keys": [ed_id], "oci": False}
        doc2 = {"signer_key_id": "", "tag": "", "assets": []}
        self.sign_raw((json.dumps(doc1) + "\n" + json.dumps(doc2) + "\n").encode(), self.ed)
        self.refused("not a single JSON object")
        # Trailing newlines inside JSON strings must not be stripped by command substitution.
        self.sign_raw(json.dumps({**base, "signer_key_id": base["signer_key_id"] + "\n"}).encode(), self.ed)
        self.refused("malformed signer")
        self.sign_raw(json.dumps({**base, "tag": TAG + "\n"}).encode(), self.ed)
        self.refused("is for")
        bad_asset = {**base["assets"][0], "sha256": base["assets"][0]["sha256"] + "\n"}
        self.sign_raw(json.dumps({**base, "assets": [bad_asset]}).encode(), self.ed)
        self.refused("isn't part of")
        self.sign_raw(json.dumps({**base, "checksum_file_sha256": base["checksum_file_sha256"] + "\n"}).encode(), self.ed)
        self.refused("checksums.txt isn't the one", "--file", self.dir / "other.txt")
        kept = {k: v for k, v in base.items() if k != "oci"}
        self.sign_raw(json.dumps(kept).encode(), self.ed)
        self.ok("--file", self.dir / ARCHIVE)
        self.sign_raw(json.dumps({**base, "oci": None}).encode(), self.ed)
        self.ok("--file", self.dir / ARCHIVE)
        self.sign_raw(json.dumps({**base, "oci": []}).encode(), self.ed)
        self.ok("--file", self.dir / ARCHIVE)
        # jq's index() also finds text inside a string, and a second JSON object
        # in public-keys.json must not override the first.
        self.publish()
        (self.checkout / "scripts" / "public-keys.json").write_text(json.dumps({"release": "x" + self.ed["public_hex"] + "x"}))
        self.refused("doesn't trust")
        (self.checkout / "scripts" / "public-keys.json").write_text(
            json.dumps({"release": []}) + "\n" + json.dumps({"release": [self.ed["public_hex"]]}) + "\n"
        )
        self.refused("doesn't trust")

    def test_fields_jq_would_hide_are_refused(self):
        text = (self.dir / "release.json").read_text().rstrip()
        self.sign_raw((text + "\n").encode(), self.ed)
        self.ok("--file", self.dir / ARCHIVE)
        withdrawn = json.dumps(["ed25519:" + "a" * 64])
        for odd in (
            text[:-1].rstrip() + f', "revoked_keys": {withdrawn}, "revoked_keys": []}}\n',
            "\ufeff" + text + "\n",
            text.replace('"tag"', '"t\\u0061g"', 1) + "\n",
            text[:-1].rstrip() + f',\n  "Revoked_Keys": {withdrawn}\n}}\n',
            text[:-1].rstrip() + f',\n  "revo\u212aed_keys": {withdrawn}\n}}\n',
            text.replace('"sha256"', '"SHA256"', 1) + "\n",
        ):
            self.sign_raw(odd.encode(), self.ed)
            self.refused("isn't written the way")

    def test_an_untrusted_signer_gets_no_benefit_from_odd_json(self):
        # release.json is only read as ours once a trusted key signed it, so the
        # script doesn't repeat every rule the release tool applies to its layout.
        stranger = self.run_tool("-gen-key")
        text = (self.dir / "release.json").read_text().replace(self.ed["public_hex"], stranger["public_hex"])
        body = text.rstrip().removesuffix("}")
        ours = json.dumps(self.ed["public_hex"])
        for raw in (
            text,
            body + f', "signer_key_id": {json.dumps(stranger["public_hex"])}}}',
            text.replace('"signer_key_id"', '"Signer_Key_ID"'),
            body + f', "Signer_Key_ID": {ours}}}',
            text + text,
        ):
            self.sign_raw(raw.encode(), stranger)
            self.refused("")
        # Naming our key while another key signs fails the signature itself.
        self.sign_raw((body + f', "signer_key_id": {ours}}}').encode(), stranger)
        self.refused("signature is wrong")

    def test_key_rules_match_the_go_code(self):
        script = (ROOT / "scripts" / "verify-release.sh").read_text()
        limit = re.search(r"maxRevokedKeys = (\d+)", (ROOT / "internal" / "release" / "mldsa.go").read_text()).group(1)
        rule = re.search(r"keyIDPattern = regexp\.MustCompile\(`\^(.+)\$`\)", (ROOT / "internal" / "pqsig" / "pqsig.go").read_text()).group(1)
        self.assertIn(f"-le {limit} ]", script)
        self.assertIn(f"length) <= {limit} and", script)
        self.assertIn(f"=~ ^{rule}$ ]]", script)
        self.assertIn(f'test("\\\\A{rule}\\\\z")', script)

    def test_an_openssl_that_cannot_check_proves_nothing(self):
        stub = self.home / "openssl"
        stub.write_text(f'#!/bin/sh\n[ "$1" != pkeyutl ] || exit 1\nexec {OPENSSL} "$@"\n')
        stub.chmod(0o755)
        self.refused("install OpenSSL 3", code=3, OPENSSL=str(stub))
        self.refused("openssl is not installed", code=3, OPENSSL="/nonexistent/openssl")
        self.trust(self.pq)
        self.publish(self.pq)
        stub.write_text(f'#!/bin/sh\n[ "$1" != list ] || exit 0\nexec {OPENSSL} "$@"\n')
        done = self.check("--file", self.dir / ARCHIVE, OPENSSL=str(stub))
        self.assertEqual((done.returncode, done.stdout), (3, f"partly verified: {TAG}, signatures: ed25519\n"), done.stderr)
        self.assertIn("OpenSSL 3.5", done.stderr)
        # A missing capability must not hide a file that doesn't match.
        self.binary.write_bytes(b"changed")
        self.refused("isn't an executable from", "--binary", self.binary, OPENSSL=str(stub))
        archive = (self.dir / ARCHIVE).read_bytes()
        (self.dir / ARCHIVE).write_bytes(b"replaced")
        self.refused("isn't the file that was released", OPENSSL=str(stub))
        sums = (self.dir / "checksums.txt").read_text()
        (self.dir / "checksums.txt").write_text(f"{hashlib.sha256(b'replaced').hexdigest()}  {ARCHIVE}\n")
        done, _, installed = self.action(OPENSSL=str(stub))
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse(installed)
        (self.dir / ARCHIVE).write_bytes(archive)
        (self.dir / "checksums.txt").write_text(sums)
        done, output, installed = self.action(OPENSSL=str(stub))
        self.assertEqual(done.returncode, 0, done.stdout)
        self.assertIn("signatures=ed25519\n", output)
        done, _, installed = self.action(OPENSSL=str(stub), require="true")
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse(installed)
        self.publish()
        self.refused("release.json.mldsa is missing", OPENSSL=str(stub))
        # A malformed or empty-signature release.json.mldsa must fail with exit 1
        # even when OpenSSL lacks ML-DSA-87, never exit 3 "partly verified".
        for bad in (
            f"junk{self.pq['key_id']}:\n",
            f"{self.pq['key_id']}:AAAA\n",
            f"{self.pq['key_id']}:!!!\n",
        ):
            (self.dir / "release.json.mldsa").write_text(bad)
            self.refused("release.json.mldsa", OPENSSL=str(stub))

    def test_a_listed_key_makes_the_second_signature_mandatory(self):
        self.trust(self.pq)
        self.refused("release.json.mldsa is missing")
        self.refused("release.json.mldsa is missing", OPENSSL="/nonexistent/openssl")
        (self.dir / "release.json.mldsa").write_text("present\n")
        path = self.checkout / "internal" / "release" / "mldsa_keys.txt"
        for text, why in (
            ("preview " + self.pq["public_hex"], "no usable Stable key"),
            ("junk", "malformed line"),
            (f"stable {self.pq['public_hex']}\nstable {self.recovery['public_hex']} extra", "malformed line"),
            (f"stable {self.pq['public_hex']}\njunk line", "unknown channel"),
            (f"stable {self.pq['public_hex']}\nstable {self.pq['public_hex']}", "repeated key"),
            (f"stable {self.pq['public_hex']}\nother {self.recovery['public_hex']}", "unknown channel"),
            (f"stable {self.pq['public_hex']}", "exactly one Preview key"),
            (f"stable {self.pq['public_hex']}\npreview {PREVIEW_KEY}\npreview {self.recovery['public_hex']}", "exactly one Preview key"),
            ("\0", "is damaged"),
        ):
            path.write_text(text + "\n")
            self.refused(why)
        path.unlink()
        self.refused("mldsa_keys.txt is missing or unreadable")

    @unittest.skipUnless(has("ml-dsa-87"), "requires OpenSSL 3.5")
    def test_crlf_key_file_matches_the_go_parser(self):
        # internal/release accepts CRLF. A checker that calls the same file
        # malformed refuses a release the product keyring would trust.
        self.trust(self.pq)
        self.publish(self.pq)
        # No trailing comment: a '#' would swallow the carriage return, and the
        # Go parser's CRLF case is an uncommented key line.
        path = self.checkout / "internal" / "release" / "mldsa_keys.txt"
        path.write_bytes(f"preview {PREVIEW_KEY}\r\nstable {self.pq['public_hex']}\r\n".encode())
        self.ok("--file", self.dir / ARCHIVE, signatures="ed25519 and ml-dsa-87")
        path.write_bytes(f"stable {self.pq['public_hex'][:10]}\r{self.pq['public_hex'][10:]}\n".encode())
        self.refused("malformed key")

    @unittest.skipUnless(has("ml-dsa-87"), "requires OpenSSL 3.5")
    def test_ml_dsa(self):
        both = "ed25519 and ml-dsa-87"
        self.trust(self.pq, self.recovery)
        self.publish(self.pq)
        self.ok("--file", self.dir / ARCHIVE, signatures=both)
        self.publish(self.recovery, self.run_tool("-gen-mldsa-key"))
        self.ok("--binary", self.binary, signatures=both)
        self.revoke(self.recovery["key_id"])
        self.refused("no signature from a key")
        self.revoke()
        self.publish(self.run_tool("-gen-mldsa-key"))
        self.refused("no signature from a key")
        self.publish(self.pq)
        old = (self.dir / "release.json.mldsa").read_text()
        # The last character has unused bits. The updater wants them to be zero.
        digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        body = old.rstrip("\n").rstrip("=")
        padding = len(old.rstrip("\n")) - len(body)
        self.assertGreater(padding, 0)
        (self.dir / "release.json.mldsa").write_text(body[:-1] + digits[digits.index(body[-1]) + 1] + "=" * padding + "\n")
        self.refused("malformed base64")
        (self.dir / "release.json.mldsa").write_text(old[:90] + "\0" + old[90:])
        self.refused("malformed")
        # CRLF line endings match Go, while a CR inside the key ID does not.
        (self.dir / "release.json.mldsa").write_bytes(old.rstrip("\n").encode() + b"\r\n")
        self.ok("--file", self.dir / ARCHIVE, signatures=both)
        for pos in (3, 15, old.index(":"), old.index(":", old.index(":") + 1)):
            (self.dir / "release.json.mldsa").write_bytes((old[:pos] + "\r" + old[pos:]).encode())
            self.refused("malformed signature line")
        (self.dir / "release.json.mldsa").write_text(old + old)
        self.refused("two signatures from")
        (self.dir / "release.json.mldsa").write_text(old + "junk\n")
        self.refused("malformed signature line")
        text = (self.dir / "release.json").read_text()
        (self.dir / "release.json").write_text(text + "\n")
        self.run_tool("-sign-only", "-dist", self.dir, "-private-key-stdin", stdin=self.ed["private_hex"])
        (self.dir / "release.json.mldsa").write_text(old)
        self.refused("ML-DSA-87 release signature is wrong")
        (self.checkout / "internal" / "release" / "mldsa_keys.txt").write_text("stable abcd\n")
        self.refused("malformed key")

    def test_the_action_checks_before_it_unpacks(self):
        action = yaml.safe_load((ROOT / "action.yml").read_text())
        step = next(s for s in action["runs"]["steps"] if s.get("id") == "download")
        run = step["run"]
        self.assertLess(run.index("scripts/verify-release.sh"), run.index("tar -xzf"))
        self.assertEqual(step["env"]["ACTION_PATH"], "${{ github.action_path }}")
        self.assertEqual(action["inputs"]["require-signature"]["default"], "false")
        for name in ("scripts/verify-release.sh", "scripts/public-keys.json", "internal/release/mldsa_keys.txt", "cmd/pipelock-release-manifest/revoked_keys.txt"):
            self.assertTrue((ROOT / name).is_file(), name)

    def action(self, *, version="9.9.9", require="false", **env):
        """Run the action's download step with curl serving self.dir."""
        action = yaml.safe_load((ROOT / "action.yml").read_text())
        run = next(s for s in action["runs"]["steps"] if s.get("id") == "download")["run"]
        bin_dir = self.home / "bin"
        bin_dir.mkdir(exist_ok=True)
        (bin_dir / "curl").write_text('#!/bin/bash\nout="" url=""\nwhile [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift ;; https://*) url="$1" ;; esac; shift; done\n'
                                      'name="${url##*/}"\n[ "$name" != latest ] || { printf \'{"tag_name":"%s"}\' "$LATEST"; exit 0; }\n[ -f "$SERVE/$name" ] || exit 22\ncp "$SERVE/$name" "$out"\n')
        (bin_dir / "uname").write_text('#!/bin/sh\n[ "$1" = -m ] && echo x86_64 || echo Linux\n')
        (bin_dir / "cosign").write_text("#!/bin/sh\nexit 0\n")
        for stub in bin_dir.iterdir():
            stub.chmod(0o755)
        work = pathlib.Path(tempfile.mkdtemp(dir=self.home))
        output = work / "output"
        done = subprocess.run(["bash", "-c", run], capture_output=True, text=True, env={
            **os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "SERVE": str(self.dir), "PIPELOCK_VERSION": version, "GH_TOKEN": "x",
            "ACTION_PATH": str(self.checkout), "REQUIRE_SIGNATURE": require, "RUNNER_TEMP": str(work), "GITHUB_PATH": str(work / "path"), "GITHUB_OUTPUT": str(output), **env})
        return done, output.read_text() if output.exists() else "", (work / "pipelock-bin" / "pipelock").exists()

    def test_the_action_end_to_end(self):
        done, output, installed = self.action()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("signatures=ed25519\n", output)
        self.assertTrue(installed)
        # A replaced archive with a matching checksums.txt passed before.
        (self.dir / ARCHIVE).write_bytes(b"replaced")
        (self.dir / "checksums.txt").write_text(f"{hashlib.sha256(b'replaced').hexdigest()}  {ARCHIVE}\n")
        done, _, installed = self.action()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("signature check failed", done.stdout)
        self.assertFalse(installed)

    def test_the_action_never_skips_the_check_for_latest(self):
        for tag in ("v2.8.0", "v9.9.9-preview.1", "v9.9.9-rc.1", "v09.1.1"):
            version = tag[1:]
            name = f"pipelock_{version}_linux_amd64.tar.gz"
            shutil.copy(self.dir / ARCHIVE, self.dir / name)
            (self.dir / "checksums.txt").write_text(f"{hashlib.sha256((self.dir / name).read_bytes()).hexdigest()}  {name}\n")
            with self.subTest(tag=tag):
                done, _, installed = self.action(version="latest", LATEST=tag)
                self.assertNotEqual(done.returncode, 0)
                self.assertFalse(installed)
                done, _, installed = self.action(version=version, require="true")
                self.assertNotEqual(done.returncode, 0)
                self.assertFalse(installed)
                done, output, installed = self.action(version=version)
                self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
                self.assertIn("::warning::", done.stdout)
                self.assertIn("signatures=none\n", output)
        self.publish()
        (self.dir / "checksums.txt").write_text(f"{hashlib.sha256((self.dir / ARCHIVE).read_bytes()).hexdigest()}  {ARCHIVE}\n")

    def test_the_action_when_the_signature_is_gone_or_uncheckable(self):
        (self.dir / "release.json.sig").unlink()
        done, _, installed = self.action()
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse(installed)
        self.publish()
        missing = "/nonexistent/openssl"
        done, output, installed = self.action(OPENSSL=missing)
        if os.path.exists("/opt/homebrew/opt/openssl@3/bin/openssl") or os.path.exists("/usr/local/opt/openssl@3/bin/openssl"):
            self.skipTest("a fallback OpenSSL is installed")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("::warning::", done.stdout)
        self.assertIn("signatures=none", output)
        self.assertTrue(installed)
        done, _, installed = self.action(OPENSSL=missing, require="true")
        self.assertNotEqual(done.returncode, 0)
        self.assertFalse(installed)
        # A missing second signature is an error, not something this runner can't check.
        self.trust(self.pq)
        done, _, installed = self.action(OPENSSL=missing)
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("release.json.mldsa is missing", done.stderr)
        self.assertFalse(installed)
        # A file that is present but not a signature is the same kind of error.
        (self.dir / "release.json.mldsa").write_text("present\n")
        done, _, installed = self.action(OPENSSL=missing)
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("malformed signature line", done.stderr)
        self.assertNotIn("::warning::", done.stdout)
        self.assertFalse(installed)

    def test_damage_known_without_openssl_is_an_error(self):
        missing = {"OPENSSL": "/nonexistent/openssl"}
        (self.dir / "release.json.sig").write_text("nope\n")
        self.refused("release.json.sig is malformed", **missing)
        self.publish()
        revoked = self.checkout / "cmd" / "pipelock-release-manifest" / "revoked_keys.txt"
        revoked.write_bytes(b"\0")
        self.refused("revoked_keys.txt is damaged", **missing)
        self.revoke()
        self.trust(self.pq)
        (self.dir / "release.json.mldsa").write_text("\n")
        self.refused("is empty", **missing)
        (self.dir / "release.json.mldsa").write_text("present\n")
        self.refused("malformed signature line", **missing)
        path = self.checkout / "internal" / "release" / "mldsa_keys.txt"
        path.write_text(f"stable {self.pq['public_hex']}\n")
        self.refused("exactly one Preview key", **missing)


if __name__ == "__main__":
    unittest.main()
