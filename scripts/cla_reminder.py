#!/usr/bin/env python3
# Copyright 2026 Pipelock contributors
# SPDX-License-Identifier: Apache-2.0

"""Ask a contributor to sign the CLA, at most twice in the life of a pull request.

cla-assistant comments on a new pull request without mentioning its author, so
people miss it. This mentions the author once after a day and once more a week
later, then stops. The commit status decides whether the CLA is signed. The
pull request's own comments are the only memory, so a rerun can't repeat an ask
unless a maintainer deletes one.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone

CONTEXT = "license/cla"
MARKER = "<!-- pipelock-cla-reminder -->"
BOT = "github-actions[bot]"
MAINTAINERS = {"OWNER", "MEMBER", "COLLABORATOR"}
FIRST_ASK = timedelta(hours=24)
SECOND_ASK = timedelta(days=7)
MAX_ASKS = 2
# Letters and digits end a word here. Markdown's underscores don't, so _CLA_ still counts.
MENTION = re.compile(
    r"(?<![^\W_])(?:CLA|contributor[\W_]+license[\W_]+agreement)(?![^\W_])", re.IGNORECASE
)
LOGIN = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})")

FIRST = (
    "@{login} Thanks for the pull request! Before we can review and merge it, please sign the "
    "[Contributor License Agreement]({link}). If you've signed and the check is still pending, "
    "your commits may use an email that isn't linked to your GitHub account."
)
SECOND = (
    "@{login} The [Contributor License Agreement]({link}) still needs your signature before we "
    "can review this. This is the last automatic reminder, and the pull request stays open."
)


def when(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def eligible_pull(pull: dict, repo: str) -> bool:
    """A person's ready pull request from a fork."""
    user = pull["user"]
    source = pull["head"]["repo"]
    if pull["state"] != "open" or pull["draft"] or not user:
        return False
    if user.get("type") != "User" or (user.get("login") or "").lower() == "ghost":
        return False
    return source is not None and source["full_name"].lower() != repo.lower()


def awaiting_signature(pull: dict, statuses: list[dict], repo: str) -> bool:
    """A person's ready pull request from a fork, with the CLA status pending on its current commit."""
    if not eligible_pull(pull, repo):
        return False
    # No status means cla-assistant hasn't answered. Say nothing on a guess.
    return [s["state"] for s in statuses if s["context"] == CONTEXT] == ["pending"]


def earlier_asks(comments: list[dict]) -> list[datetime]:
    """Our own marked comments, plus any maintainer comment in the conversation that mentions the CLA.

    Any mention counts, whatever it says. Guessing at wording would nag someone a person already told.
    """
    asks = []
    for comment in comments:
        body = comment["body"] or ""
        user = comment["user"] or {}
        login = user.get("login") or ""
        ours = login == BOT and MARKER in body
        # cla-assistant's own comment is the one people miss, so bots never count as a maintainer ask.
        maintainer = (
            comment["author_association"] in MAINTAINERS
            and user.get("type") != "Bot"
            and login.lower() != "claassistant"
            and bool(MENTION.search(body))
        )
        if ours or maintainer:
            # An edit can add the request later, so the wait starts at the latest version.
            asks.append(when(comment.get("updated_at") or comment["created_at"]))
    return sorted(asks)


def next_message(pull: dict, asks: list[datetime], repo: str, now: datetime) -> str | None:
    login = pull["user"]["login"]
    if len(asks) >= MAX_ASKS or not LOGIN.fullmatch(login):
        return None
    if not asks and now - when(pull["created_at"]) >= FIRST_ASK:
        text = FIRST
    elif asks and now - asks[-1] >= SECOND_ASK:
        text = SECOND
    else:
        return None
    link = f"https://cla-assistant.io/{repo}?pullRequest={pull['number']}"
    return f"{MARKER}\n{text.format(login=login, link=link)}"


def gh(*args: str, stdin: str | None = None):
    result = subprocess.run(["gh", "api", *args], input=stdin, check=True, capture_output=True, text=True, timeout=60)
    return json.loads(result.stdout)


def pages(path: str) -> list:
    return [item for page in gh("--paginate", "--slurp", path) for item in page]


def commit_statuses(repo: str, sha: str) -> list[dict]:
    status_pages = gh("--paginate", "--slurp", f"repos/{repo}/commits/{sha}/status?per_page=100")
    if not status_pages:
        raise ValueError("empty combined status response")
    statuses = [status for page in status_pages for status in page["statuses"]]
    if len(statuses) < status_pages[0]["total_count"]:
        raise ValueError("incomplete combined status response")
    return statuses


def message_due(repo: str, number: int, now: datetime) -> str | None:
    """Decide from one fresh read of the pull request, its CLA status and its comments, in that order."""
    pull = gh(f"repos/{repo}/pulls/{number}")
    if not eligible_pull(pull, repo):
        return None
    if not awaiting_signature(pull, commit_statuses(repo, pull["head"]["sha"]), repo):
        return None
    comments = pages(f"repos/{repo}/issues/{number}/comments?per_page=100")
    return next_message(pull, earlier_asks(comments), repo, now)


def error_detail(error: Exception) -> str:
    if isinstance(error, subprocess.CalledProcessError):
        match = re.search(r"\bHTTP \d{3}\b", error.stderr or "")
        if match:
            return f"{type(error).__name__}, {match.group(0)}"
        return f"{type(error).__name__}, exit {error.returncode}"
    return type(error).__name__


def run(repo: str, post: bool, now: datetime) -> int:
    failed = 0
    for listed in pages(f"repos/{repo}/pulls?state=open&per_page=100"):
        number = listed["number"]
        try:
            if not eligible_pull(listed, repo):
                continue
            message = message_due(repo, number, now)
            if message is None:
                print(f"#{number}: nothing due")
            elif not post:
                print(f"#{number}: would post\n{message}")
            else:
                gh("--method", "POST", f"repos/{repo}/issues/{number}/comments", "--input", "-",
                   stdin=json.dumps({"body": message}))
                print(f"#{number}: asked")
        except (subprocess.SubprocessError, OSError, KeyError, TypeError, ValueError) as error:
            # One unreadable pull request must not hide the others, and never leads to a guess.
            print(f"::warning::#{number}: not checked ({error_detail(error)})")
            failed += 1
    return failed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--post", action="store_true", help="post comments; without it, only print them")
    args = parser.parse_args()
    return 1 if run(os.environ["GITHUB_REPOSITORY"], args.post, datetime.now(timezone.utc)) else 0


if __name__ == "__main__":
    sys.exit(main())
