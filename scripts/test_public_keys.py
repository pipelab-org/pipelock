# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/public_keys.py: the keys main builds embed, and the check that keeps them current."""

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import public_keys as pk  # noqa: E402

LICENSE, RULES, RULES2, RELEASE = "a1" * 32, "b2" * 32, "c3" * 32, "d4" * 32


class PublicKeys(unittest.TestCase):
    def load(self, keys, keyring=f'var DefaultKeyringHex = "{RULES}"\n'):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "scripts").mkdir()
            (root / "internal" / "rules").mkdir(parents=True)
            (root / "scripts" / "public-keys.json").write_text(keys if isinstance(keys, str) else json.dumps(keys))
            (root / "internal" / "rules" / "keyring.go").write_text(keyring)
            return pk.load(root)

    def good(self, **change):
        return {"license": [LICENSE], "rules": [RULES, RULES2], "release": [RELEASE], **change}

    def test_names_every_build_input(self):
        self.assertEqual(self.load(self.good()), {
            "LICENSE_PUBLIC_KEY": LICENSE, "RULES_KEYRING_HEX": f"{RULES},{RULES2}", "RELEASE_KEYRING_HEX": RELEASE})
        config = (ROOT / ".goreleaser.yaml").read_text()
        for name in pk.NAMES.values():
            self.assertIn("{{.Env." + name + "}}", config)

    def test_refuses_a_missing_malformed_or_shared_key(self):
        missing = self.good()
        del missing["release"]
        bad = [missing, self.good(extra=[RULES2]), [], "", "{}", self.good(license=[LICENSE, "e5" * 32])]
        for kind in pk.NAMES:
            for value in ([], None, "a1" * 32, [""], [None], ["a1" * 31], ["A1" * 32], ["zz" * 32], [LICENSE + "\n"], [LICENSE + "," + RELEASE]):
                bad.append(self.good(**{kind: value}))
        bad += [self.good(license=[RULES]), self.good(license=[RELEASE]), self.good(release=[RELEASE, RULES2]),
                self.good(release=[RELEASE, LICENSE]), self.good(rules=[RULES, RULES]), self.good(rules=[RULES, RELEASE])]
        for keys in bad:
            with self.subTest(keys=keys), self.assertRaises(ValueError):
                self.load(keys)

    def test_the_compiled_rules_key_must_be_a_rules_key(self):
        for keyring in (f'var DefaultKeyringHex = "{RELEASE}"\n', f'var DefaultKeyringHex = "{"e5" * 32}"\n', "", f'var Renamed = "{RULES}"\n',
                        f'var DefaultKeyringHex = "{RULES}"\nvar DefaultKeyringHex = "{RULES}"\n'):
            with self.subTest(keyring=keyring), self.assertRaises(ValueError):
                self.load(self.good(), keyring)

    def test_match_accepts_the_same_keys_and_nothing_else(self):
        keys = self.load(self.good())
        pk.match(keys, dict(keys, RULES_KEYRING_HEX=f"{RULES2.upper()},{RULES}"))
        pk.match(keys, dict(keys, RULES_KEYRING_HEX=f"{RULES2},{RULES},{RULES.upper()}"))
        for name in pk.NAMES.values():
            other = "e5" * 32
            for value in (None, "", other, keys[name] + "," + other, keys[name] + ",", "," + keys[name], keys[name] + " "):
                with self.subTest(name=name, value=value), self.assertRaisesRegex(ValueError, name):
                    environ = dict(keys)
                    if value is None:
                        del environ[name]
                    else:
                        environ[name] = value
                    pk.match(keys, environ)
        with self.assertRaises(ValueError):
            pk.match(keys, dict(keys, RULES_KEYRING_HEX=RULES))

    def run_cli(self, *args, **environ):
        env = {k: v for k, v in os.environ.items() if k not in pk.NAMES.values()}
        return subprocess.run([sys.executable, str(ROOT / "scripts" / "public_keys.py"), *args], env={**env, **environ},
                              capture_output=True, text=True)

    def test_the_shipped_file_is_valid_and_published(self):
        result = self.run_cli("env")
        self.assertEqual(result.returncode, 0, result.stderr)
        keys = dict(line.split("=", 1) for line in result.stdout.splitlines())
        self.assertEqual(keys, pk.load())
        self.assertIn(keys["LICENSE_PUBLIC_KEY"], (ROOT / "SECURITY.md").read_text())
        self.assertEqual(self.run_cli("match", **keys).returncode, 0)
        for args, environ in ((("match",), {}), (("match",), dict(keys, RELEASE_KEYRING_HEX=RELEASE)), ((), keys), (("env", "x"), keys)):
            with self.subTest(args=args):
                result = self.run_cli(*args, **environ)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")
                self.assertNotIn("Traceback", result.stderr)

    def test_release_and_preview_stop_when_the_file_is_out_of_date(self):
        import yaml
        name = "Check the public keys main builds embed"
        for workflow, job, before in (("release.yaml", None, "Install and verify GoReleaser"), ("preview.yaml", "plan", None)):
            with self.subTest(workflow=workflow):
                jobs = yaml.safe_load((ROOT / ".github" / "workflows" / workflow).read_text())["jobs"]
                found = [(j, spec["steps"]) for j, spec in jobs.items() if any(s.get("name") == name for s in spec.get("steps", []))]
                self.assertEqual(len(found), 1)
                self.assertIn(job, (None, found[0][0]))
                names = [s.get("name") for s in found[0][1]]
                step = found[0][1][names.index(name)]
                self.assertEqual(step["run"], "python3 scripts/public_keys.py match")
                self.assertEqual(step["env"], {n: "${{ secrets." + n + " }}" for n in pk.NAMES.values()})
                self.assertNotIn("continue-on-error", step)
                want = None if workflow == "release.yaml" else (
                    "${{ steps.plan.outputs.build == 'true' && steps.plan.outputs.publish == 'true' }}")
                self.assertEqual(step.get("if"), want)
                self.assertTrue(any("actions/checkout@" in s.get("uses", "") for s in found[0][1][:names.index(name)]))
                if before:
                    self.assertLess(names.index(name), names.index(before))


if __name__ == "__main__":
    unittest.main()
