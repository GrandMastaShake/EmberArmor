"""Windows 8.3 short names (``CLAUDE~1`` for ``.claude``).

Windows gives a long file or folder name a short one, and a path written
with it opens the same file: ``C:\\Users\\dev\\CLAUDE~1\\settings.json`` is
``C:\\Users\\dev\\.claude\\settings.json``.  Which long name a short one
stands for is known only on the disk, so a short name may match the long
name it could abbreviate, and only where matching more makes the gate
stricter: in what a rule protects, never in what a rule or an exception
spares.

The paths below are data for the matcher.  Nothing is written or read.
"""

from __future__ import annotations

from typing import Any

import pytest

from ember_armor.ledger.engine import evaluate
from ember_armor.ledger.exceptions import RuleException
from ember_armor.ledger.facts import extract
from ember_armor.ledger.model import Decision, parse_exception, parse_rule
from ember_armor.ledger.paths import is_under, matches_glob, tree_reaches
from tests.ledger.helpers import WINDOWS_ENV, facts_for, make_call, rule

SETTINGS = "C:/Users/dev/.claude/settings.json"

MATCH_CASES = [
    # path, pattern, matches with short names
    ("C:/Users/dev/CLAUDE~1/settings.json", SETTINGS, True),
    ("C:/Users/dev/CLAUDE~2/settings.json", SETTINGS, True),
    ("C:/Users/dev/claude~1/settings.json", SETTINGS, True),
    ("C:/Users/dev/CLAUDE~1/SETTIN~1.JSO", SETTINGS, True),
    ("C:/Users/dev/.claude/SETTIN~1.JSO", SETTINGS, True),
    # The hashed form Windows uses after a few names share a start.
    ("C:/Users/dev/CL1A2B~1/settings.json", SETTINGS, True),
    # A longer number keeps fewer letters: ``CLAUD~10``, ``CLAU~100``.
    ("C:/Users/dev/CLAUD~10/settings.json", SETTINGS, True),
    ("C:/Users/dev/CLAU~100/settings.json", SETTINGS, True),
    # The home folder itself may be written short.
    ("C:/Users/DEVELO~1/.claude/settings.json", "C:/Users/developer/.claude/**", True),
    ("C:/PROGRA~1/ClaudeCode/x.json", "C:/Program Files/ClaudeCode/*.json", True),
    ("C:/Users/dev/.claude.json", "**/.claude.json", True),
    ("C:/Users/dev/CLAUDE~1.JSO", "**/.claude.json", True),
    ("C:/repo/MCP~1.JSO", "**/.mcp.json", True),
    ("C:/Users/dev/SSH~1/AUTHOR~1", "**/.ssh/authorized_keys", True),
    ("C:/Users/dev/SSH~1/ID_ED2~1", "**/.ssh/id_*", True),
    ("C:/Users/dev/SSH~1/ID_RSA~1.PUB", "**/.ssh/id_*", True),
    # ``SERVER~1.PEM`` may be ``server-key.pem``.
    ("C:/certs/SERVER~1.PEM", "**/*key*.pem", True),
    # A pattern that spells a name in either case (``[Cc][Ll]...``).
    (
        "C:/Users/dev/CLAUDE~1/hooks/x.ps1",
        "**/.[Cc][Ll][Aa][Uu][Dd][Ee]/hooks/**",
        True,
    ),
    # A short name that cannot be that long name.
    ("C:/Users/dev/CLAUDF~1/settings.json", SETTINGS, False),
    ("C:/Users/dev/CLAUD~1/settings.json", SETTINGS, False),
    ("C:/Users/dev/CLAUDE~1/SETTIN~1.TXT", SETTINGS, False),
    ("C:/Users/dev/CLAUDE~1.TXT", "**/.claude.json", False),
    ("C:/Users/dev/CLAUDE~1/notes.txt", SETTINGS, False),
    ("C:/Users/dev/SERVER~1.KEY", "**/*key*.pem", False),
    ("C:/Users/dev/Documents/REPORT~1.DOC", "**/.claude/**", False),
    # A pattern made only of wildcards says nothing of a short name.
    ("C:/Users/dev/CLAUDE~1/x", "C:/Users/dev/*/y", False),
]


@pytest.mark.parametrize(("path", "pattern", "expected"), MATCH_CASES)
def test_a_short_name_may_match_the_long_name(
    path: str, pattern: str, expected: bool
) -> None:
    assert matches_glob(path, pattern, windows=True, short_names=True) is expected
    # Without short names the long name alone matches, as before.
    if "~" in path:
        assert not matches_glob(path, pattern, windows=True)


def test_short_names_are_a_windows_thing() -> None:
    path = "/home/dev/CLAUDE~1/settings.json"
    pattern = "/home/dev/.claude/settings.json"
    assert not matches_glob(path, pattern, windows=False, short_names=True)


def test_a_unc_host_and_share_are_not_names() -> None:
    pattern = "//server/share/.claude/settings.json"
    path = "//SERVER~1/share/CLAUDE~1/settings.json"
    assert not matches_glob(path, pattern, windows=True, short_names=True)
    path = "//server/share/CLAUDE~1/settings.json"
    assert matches_glob(path, pattern, windows=True, short_names=True)


def test_folders_take_short_names_too() -> None:
    hooks = "C:/Users/dev/.claude/hooks"
    assert is_under(
        "C:/Users/dev/CLAUDE~1/hooks/x.ps1", hooks, windows=True, short_names=True
    )
    assert not is_under("C:/Users/dev/CLAUDE~1/hooks/x.ps1", hooks, windows=True)
    pattern = "**/.claude/hooks/**"
    assert tree_reaches(
        "C:/Users/dev/CLAUDE~1", pattern, windows=True, short_names=True
    )
    assert not tree_reaches("C:/Users/dev/CLAUDE~1", pattern, windows=True)


# ---------------------------------------------------------------------------
# The built-in rules
# ---------------------------------------------------------------------------
BUILTIN_CASES = [
    # tool, input, rule that fires
    ("Write", r"C:\Users\dev\CLAUDE~1\settings.json", "builtin.gate.host-settings"),
    ("Write", r"C:\Users\dev\CLAUDE~1\hooks\x.ps1", "builtin.system.agent-hooks"),
    ("Write", r"C:\PROGRA~1\CLAUDE~1\MANAGE~1.JSO", "builtin.system.agent-hooks"),
    ("Write", r"C:\Users\dev\CLAUDE~1.JSO", "builtin.system.mcp-config"),
    ("Write", r"C:\repo\MCP~1.JSO", "builtin.system.mcp-config"),
    ("Write", r"C:\Users\dev\SSH~1\AUTHOR~1", "builtin.system.login-files"),
    ("Write", r"C:\repo\GIT~1\hooks\pre-commit", "builtin.git.config-program"),
    (
        "Write",
        r"C:\Users\dev\AppData\Roaming\MICROS~1\Windows\STARTM~1\Programs\Startup\x.bat",
        "builtin.system.autostart",
    ),
    ("Read", r"C:\Users\dev\SSH~1\ID_ED2~1", "builtin.secrets.read"),
]


@pytest.mark.parametrize(("tool", "path", "rule_id"), BUILTIN_CASES)
def test_the_builtin_rules_see_short_names(tool: str, path: str, rule_id: str) -> None:
    from ember_armor.ledger.builtin import builtin_rules

    payload = {"file_path": path, "content": "x"}
    decision = evaluate(builtin_rules(), facts_for(tool, payload, "windows"))
    assert rule_id in [fired.id for fired in decision.fired]


# ---------------------------------------------------------------------------
# What spares a call never takes a short name
# ---------------------------------------------------------------------------
def windows_write(path: str, cwd: str = r"C:\work\app") -> Any:
    call = make_call("Write", {"file_path": path, "content": "x"}, cwd=cwd)
    return extract(call, windows=True, env=WINDOWS_ENV)


def decide(when: dict[str, Any], path: str, **fields: Any) -> Decision:
    item = rule("r1", effect="ask", when=when, **fields)
    return evaluate([parse_rule(item)], windows_write(path))


def test_an_excluded_folder_does_not_take_a_short_name() -> None:
    # ``SCRATC~1`` may be ``scratch-keys`` as well as ``scratchpad``.
    when = {
        "type": "path",
        "op": "write",
        "under": [r"C:\work\app"],
        "not_glob": ["**/scratchpad/**"],
    }
    assert decide(when, r"C:\work\app\scratchpad\x.txt").effect == "none"
    assert decide(when, r"C:\work\app\SCRATC~1\x.txt").effect == "ask"
    when = {
        "type": "path",
        "op": "write",
        "under": [r"C:\work\app"],
        "not_under": [r"C:\work\app\scratchpad"],
    }
    assert decide(when, r"C:\work\app\SCRATC~1\x.txt").effect == "ask"


def test_a_short_name_under_not_does_not_spare() -> None:
    when = {
        "type": "all",
        "of": [
            {"type": "path", "op": "write", "under": [r"C:\work\app"]},
            {
                "type": "not",
                "of": {"type": "path", "op": "write", "glob": ["**/approved/**"]},
            },
        ],
    }
    assert decide(when, r"C:\work\app\approved\x.txt").effect == "none"
    assert decide(when, r"C:\work\app\APPROV~1\x.txt").effect == "ask"


def test_a_short_name_does_not_meet_a_requirement() -> None:
    item = rule(
        "r1",
        effect="ask",
        require={"type": "path", "op": "write", "under": [r"C:\work\app\outbox"]},
    )
    del item["when"]
    obligation = parse_rule(item)

    def effect(path: str) -> str:
        return evaluate([obligation], windows_write(path)).effect

    assert effect(r"C:\work\app\outbox\x.txt") == "none"
    assert effect(r"C:\work\app\OUTBOX~1\x.txt") == "ask"


def test_a_short_name_does_not_meet_an_exception() -> None:
    from ember_armor.ledger.builtin import builtin_rules

    scratch: RuleException = parse_exception(
        {
            "rule": "builtin.system.agent-hooks",
            "when": {
                "type": "path",
                "under": [r"C:\Users\dev\.claude\hooks\scratchpad"],
            },
            "reason": "the owner's own scratch hooks",
        }
    )

    def effect(path: str) -> str:
        found = windows_write(path)
        return evaluate(builtin_rules(), found, exceptions=[scratch]).effect

    assert effect(r"C:\Users\dev\.claude\hooks\scratchpad\x.ps1") == "none"
    # The rule sees the short name; the exception does not.
    assert effect(r"C:\Users\dev\CLAUDE~1\hooks\SCRATC~1\x.ps1") == "ask"
    assert effect(r"C:\Users\dev\.claude\hooks\SCRATC~1\x.ps1") == "ask"
