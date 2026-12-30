#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""CLA reminder: who gets asked, when, and never more than twice."""

import io
import json
import re
import subprocess
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from pathlib import Path
from unittest import mock

from scripts import cla_reminder as cla

ROOT = Path(__file__).resolve().parents[1]
REPO = "example/project"
OPENED = cla.when("2026-01-01T00:00:00Z")


def pull(**over):
    base = {"number": 7, "state": "open", "draft": False, "created_at": "2026-01-01T00:00:00Z",
            "user": {"login": "new-person", "type": "User"},
            "head": {"sha": "a" * 40, "repo": {"full_name": "new-person/project"}}}
    return {**base, **over}


def comment(at, body, login=cla.BOT, association="NONE"):
    return {"created_at": at, "body": body, "user": {"login": login}, "author_association": association}


class Decide(unittest.TestCase):
    def test_only_a_pending_status_on_a_persons_fork(self):
        pending = [{"context": "license/cla", "state": "pending"}]
        self.assertTrue(cla.awaiting_signature(pull(), pending, REPO))
        for statuses in ([], [{"context": "license/cla", "state": "success"}], [{"context": "ci", "state": "pending"}],
                         [{"context": "license/cla", "state": "error"}]):
            self.assertFalse(cla.awaiting_signature(pull(), statuses, REPO))
        for change in ({"state": "closed"}, {"draft": True}, {"user": {"login": "b[bot]", "type": "Bot"}},
                       {"head": {"sha": "a", "repo": None}}, {"head": {"sha": "a", "repo": {"full_name": "Example/Project"}}}):
            with self.subTest(change=change):
                self.assertFalse(cla.awaiting_signature(pull(**change), pending, REPO))

    def test_two_asks_then_silence(self):
        def at(asks, **age):
            return cla.next_message(pull(), asks, REPO, OPENED + timedelta(**age))
        self.assertIsNone(at([], hours=23))
        first = at([], hours=24)
        self.assertIn("@new-person Thanks for the pull request!", first)
        self.assertIn("https://cla-assistant.io/example/project?pullRequest=7", first)
        asked = [OPENED + timedelta(days=1)]
        self.assertIsNone(at(asked, days=7, hours=23))
        self.assertIn("last automatic reminder", at(asked, days=8))
        self.assertIsNone(at(asked + [OPENED + timedelta(days=8)], days=400))

    def test_a_login_that_is_not_a_login_is_never_written(self):
        odd = pull(user={"login": "x @everyone", "type": "User"})
        self.assertIsNone(cla.next_message(odd, [], REPO, OPENED + timedelta(days=3)))

    def test_what_counts_as_an_ask(self):
        marked = cla.MARKER + "\nplease sign"
        asks = cla.earlier_asks([
            comment("2026-01-02T00:00:00Z", marked),
            comment("2026-01-03T00:00:00Z", "Please sign the CLA above", "maintainer", "MEMBER"),
            comment("2026-01-04T00:00:00Z", "A bot summary with no marker"),
            comment("2026-01-05T00:00:00Z", marked, "new-person"),
            comment("2026-01-06T00:00:00Z", "I signed the CLA", "new-person"),
            comment("2026-01-07T00:00:00Z", "Sign our CLA", "CLAassistant"),
            comment("2026-01-08T00:00:00Z", "Nice declarative code", "maintainer", "OWNER"),
        ])
        self.assertEqual([a.day for a in asks], [2, 3])


class Run(unittest.TestCase):
    def run_with(self, comments, *, post=True, status="pending", fail=()):
        posted = []

        def gh(*args, stdin=None):
            path = next(a for a in args if a.startswith("repos/"))
            if any(part in path for part in fail):
                raise subprocess.CalledProcessError(1, "gh")
            if "POST" in args:
                posted.append(json.loads(stdin)["body"])
                return {}
            if "/pulls?" in path:
                return [[pull(), pull(number=8, state="open", head={"sha": "b" * 40, "repo": {"full_name": REPO}})]]
            if "/status" in path:
                return {"statuses": [{"context": "license/cla", "state": status}]}
            return [comments + [comment("2026-01-02T00:00:00Z", b) for b in posted]]
        with mock.patch.object(cla, "gh", gh), redirect_stdout(io.StringIO()):
            codes = [cla.run(REPO, post, OPENED + timedelta(days=d)) for d in (1, 1, 2, 9, 9, 30)]
        return codes, posted

    def test_repeated_runs_post_twice_in_total(self):
        codes, posted = self.run_with([])
        self.assertEqual(codes, [0] * 6)
        self.assertEqual(len(posted), 2)
        self.assertIn("Thanks", posted[0])
        self.assertIn("last automatic", posted[1])

    def test_signed_printing_only_and_unreadable_post_nothing(self):
        self.assertEqual(self.run_with([], status="success")[1], [])
        self.assertEqual(self.run_with([], post=False)[1], [])
        for broken in ("/status", "/comments"):
            codes, posted = self.run_with([], fail=(broken,))
            self.assertEqual(posted, [])
            self.assertTrue(all(codes))


class Workflow(unittest.TestCase):
    def test_trusted_triggers_and_least_permissions(self):
        text = (ROOT / ".github/workflows/cla-reminder.yaml").read_text()
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        self.assertNotRegex(code, r"pull_request|issue_comment|workflow_run|secrets\.|\bref: ")
        self.assertRegex(code, r"(?m)^permissions: \{\}$")
        self.assertEqual(re.findall(r"(?m)^      ([a-z-]+: (?:read|write))$", code),
                         ["contents: read", "statuses: read", "pull-requests: write"])
        self.assertIn("if: github.ref == 'refs/heads/main'", code)


if __name__ == "__main__":
    unittest.main()
