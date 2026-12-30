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


def comment(at, body, login=cla.BOT, association="NONE", user_type=None):
    user = None if login is None else {"login": login, **({"type": user_type} if user_type else {})}
    return {"created_at": at, "body": body, "user": user, "author_association": association}


class Decide(unittest.TestCase):
    def test_only_a_pending_status_on_a_persons_fork(self):
        pending = [{"context": "license/cla", "state": "pending"}]
        self.assertTrue(cla.awaiting_signature(pull(), pending, REPO))
        for statuses in ([], [{"context": "license/cla", "state": "success"}], [{"context": "ci", "state": "pending"}],
                         [{"context": "license/cla", "state": "error"}]):
            self.assertFalse(cla.awaiting_signature(pull(), statuses, REPO))
        for change in ({"state": "closed"}, {"draft": True}, {"user": None},
                       {"user": {"login": "ghost", "type": "User"}},
                       {"user": {"login": "b[bot]", "type": "Bot"}},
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
        for bad in ("x @everyone", "alice\n", "-alice", "a" * 40):
            with self.subTest(login=bad):
                odd = pull(user={"login": bad, "type": "User"})
                self.assertIsNone(cla.next_message(odd, [], REPO, OPENED + timedelta(days=3)))

    def test_what_counts_as_an_ask(self):
        marked = cla.MARKER + "\nplease sign"
        asks = cla.earlier_asks([
            comment("2026-01-02T00:00:00Z", marked),
            comment("2026-01-03T00:00:00Z", "Please sign the CLA above", "maintainer", "MEMBER", "User"),
            comment("2026-01-04T00:00:00Z", "A bot summary with no marker"),
            comment("2026-01-05T00:00:00Z", marked, "new-person"),
            comment("2026-01-06T00:00:00Z", "I signed the CLA", "new-person"),
            comment("2026-01-07T00:00:00Z", "Sign our CLA", "CLAassistant", "COLLABORATOR", "User"),
            comment("2026-01-08T00:00:00Z", "Nice declarative code", "maintainer", "OWNER", "User"),
            comment("2026-01-09T00:00:00Z", "Please sign the CLA", None, "MEMBER"),
            comment("2026-01-11T00:00:00Z", "Thanks, your CLA is already signed", "maintainer", "OWNER", "User"),
            comment("2026-01-12T00:00:00Z", "Please finish the **Contributor License\n> Agreement**", "maintainer", "OWNER", "User"),
            comment("2026-01-10T00:00:00Z", "Please sign the CLA", "helper[bot]", "COLLABORATOR", "Bot"),
        ])
        self.assertEqual([a.day for a in asks], [2, 3, 9, 11, 12])


    def test_a_mention_survives_markdown_but_not_other_words(self):
        for body in ("_CLA_", "**CLA**", "__cla__.", "[CLA](https://example.com)", "_Contributor_ _License_ _Agreement_",
                     "contributor-license-agreement"):
            with self.subTest(body=body):
                self.assertTrue(cla.MENTION.search(f"Please sign the {body}"))
        for body in ("class", "CLAs1", "xCLA", "CLA2", "declarative", "contributor license agreements2"):
            with self.subTest(body=body):
                self.assertIsNone(cla.MENTION.search(f"About {body} here"))

    def test_an_edited_comment_counts_from_the_edit(self):
        edited = {**comment("2026-01-01T00:00:00Z", "The CLA is still open", "m", "OWNER", "User"), "updated_at": "2026-01-10T00:00:00Z"}
        asks = cla.earlier_asks([edited])
        self.assertIsNone(cla.next_message(pull(), asks, REPO, cla.when("2026-01-16T23:00:00Z")))
        self.assertIsNotNone(cla.next_message(pull(), asks, REPO, cla.when("2026-01-17T00:00:00Z")))


class Run(unittest.TestCase):
    def run_with(self, comments, *, post=True, status="pending", fail=(), status_pages=None, pulls=None, fresh=None):
        posted = []
        status_calls = []
        self.reads = []

        def gh(*args, stdin=None):
            path = next(a for a in args if a.startswith("repos/"))
            self.reads.append("POST" if "POST" in args else path.split("?")[0].split("/")[-1])
            if any(part in path for part in fail):
                raise subprocess.CalledProcessError(
                    1, "gh", stderr="gh: Resource not accessible by integration (HTTP 403)\n"
                )
            if "POST" in args:
                if "POST" in fail:
                    raise subprocess.CalledProcessError(
                        1, "gh", stderr="gh: Resource not accessible by integration (HTTP 403)\n"
                    )
                posted.append(json.loads(stdin)["body"])
                return {}
            if "/pulls?" in path:
                return [pulls if pulls is not None else [
                    pull(), pull(number=8, state="open", head={"sha": "b" * 40, "repo": {"full_name": REPO}})
                ]]
            if path.endswith("/pulls/7"):
                return fresh or (pulls or [pull()])[0]
            if "/status" in path and "f" * 40 in path:
                return [{"total_count": 1, "statuses": [{"context": "license/cla", "state": "success"}]}]
            if "/status" in path:
                status_calls.append(path)
                if status_pages is not None:
                    return status_pages
                return [{"total_count": 1, "statuses": [{"context": "license/cla", "state": status}]}]
            return [comments + [comment("2026-01-02T00:00:00Z", b) for b in posted]]
        buf = io.StringIO()
        with mock.patch.object(cla, "gh", gh), redirect_stdout(buf):
            codes = [cla.run(REPO, post, OPENED + timedelta(days=d)) for d in (1, 1, 2, 9, 9, 30)]
        return codes, posted, status_calls, buf.getvalue()

    def test_repeated_runs_post_twice_in_total(self):
        codes, posted, status_calls, _ = self.run_with([])
        self.assertEqual(codes, [0] * 6)
        self.assertEqual(len(posted), 2)
        self.assertIn("Thanks", posted[0])
        self.assertIn("last automatic", posted[1])
        # Same-repo PR #8 is skipped before querying commit statuses.
        self.assertTrue(all("b" * 40 not in path for path in status_calls))

    def test_maintainer_ask_and_new_push_preserve_two_ask_limit(self):
        maintainer = [comment("2026-01-01T12:00:00Z", "Could you sign the CLA?", "maintainer", "OWNER", "User")]
        codes, posted, _, _ = self.run_with(maintainer)
        self.assertEqual(codes, [0] * 6)
        self.assertEqual(len(posted), 1)
        self.assertIn("last automatic", posted[0])

        # Pushing a new commit after two asks must not trigger a third ask.
        pushed = [pull(head={"sha": "c" * 40, "repo": {"full_name": "new-person/project"}})]
        two_asks = maintainer + [comment("2026-01-10T00:00:00Z", posted[0])]
        codes, extra, _, _ = self.run_with(two_asks, pulls=pushed)
        self.assertEqual(codes, [0] * 6)
        self.assertEqual(extra, [])

    def test_the_post_follows_one_fresh_read_with_comments_last(self):
        self.run_with([])
        self.assertEqual(self.reads[:5], ["pulls", "7", "status", "comments", "POST"])
        self.assertEqual(self.reads.count("7"), self.reads.count("pulls"))
        # A maintainer's request that lands before that comment read uses up the last ask.
        asked = [comment("2026-01-02T00:00:00Z", cla.MARKER), comment("2026-01-09T12:00:00Z", "Please sign the CLA", "m", "MEMBER", "User")]
        self.assertEqual(self.run_with(asked)[1], [])

    def test_a_signed_push_close_or_draft_since_the_list_posts_nothing(self):
        for fresh in (pull(head={"sha": "f" * 40, "repo": {"full_name": "new-person/project"}}),
                      pull(state="closed"), pull(draft=True)):
            codes, posted, _, out = self.run_with([], fresh=fresh)
            self.assertEqual((codes, posted), ([0] * 6, []))
            self.assertIn("nothing due", out)
        codes, posted, _, _ = self.run_with([], fail=("/pulls/7",))
        self.assertEqual(posted, [])
        self.assertTrue(all(codes))

    def test_paginated_and_incomplete_combined_status(self):
        pages = [
            {"total_count": 2, "statuses": [{"context": "ci/other", "state": "success"}]},
            {"total_count": 2, "statuses": [{"context": "license/cla", "state": "pending"}]},
        ]
        codes, posted, _, _ = self.run_with([], status_pages=pages)
        self.assertEqual(codes, [0] * 6)
        self.assertEqual(len(posted), 2)

        truncated = [{"total_count": 2, "statuses": [{"context": "ci/other", "state": "success"}]}]
        codes, posted, _, out = self.run_with([], status_pages=truncated)
        self.assertEqual(posted, [])
        self.assertTrue(all(codes))
        self.assertIn("::warning::#7: not checked (ValueError)", out)

    def test_signed_printing_only_and_unreadable_post_nothing(self):
        self.assertEqual(self.run_with([], status="success")[1], [])
        self.assertEqual(self.run_with([], post=False)[1], [])
        for broken in ("/status", "/comments", "POST"):
            codes, posted, _, out = self.run_with([], fail=(broken,))
            self.assertEqual(posted, [])
            self.assertTrue(all(codes))
            self.assertIn("HTTP 403", out)


class Workflow(unittest.TestCase):
    def test_trusted_triggers_and_least_permissions(self):
        text = (ROOT / ".github/workflows/cla-reminder.yaml").read_text()
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        self.assertNotRegex(code, r"pull_request|issue_comment|workflow_run|secrets\.|\bref: ")
        self.assertRegex(code, r"(?m)^permissions: \{\}$")
        self.assertEqual(re.findall(r"(?m)^      ([a-z-]+: (?:read|write))$", code),
                         ["contents: read", "statuses: read", "pull-requests: write"])
        self.assertIn("if: github.ref == 'refs/heads/main'", code)
        self.assertRegex(code, r"(?ms)workflow_dispatch:.*?\n      post:.*?\n        type: boolean\n        default: false\b")
        self.assertRegex(code, r"(?ms)^concurrency:\n  group: cla-reminder\n  cancel-in-progress: false\b")
        self.assertRegex(code, r"(?ms)uses: actions/checkout@[0-9a-f]{40}\b.*?\n        with:\n          persist-credentials: false\b")
        self.assertIn("POST: ${{ github.event_name == 'schedule' || inputs.post == true }}", code)


if __name__ == "__main__":
    unittest.main()
