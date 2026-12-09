"""Audit log: hash chain, locking, redaction, verification and history."""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from ember_armor.ledger.audit import (
    GENESIS,
    AuditLog,
    entry_hash,
    restore,
    summarise,
)
from ember_armor.ledger.redact import REDACTED, redact_argv, redact_text, redact_value
from tests.ledger.helpers import facts_for, make_call

OCTOBER = datetime(2026, 10, 2, 12, 0, tzinfo=UTC)


def record(index: int = 0, **fields: Any) -> dict[str, Any]:
    base = {
        "session": "s1",
        "tool": "Bash",
        "cwd": "/w",
        "decision": "none",
        "rules": [],
        "mode": "observe",
        "n": index,
    }
    return {**base, **fields}


def lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines()


def test_entries_are_chained(tmp_path: Path) -> None:
    log = AuditLog(tmp_path / "audit")
    first = log.append(record(0), OCTOBER)
    second = log.append(record(1), OCTOBER)

    assert first["prev"] == GENESIS
    assert second["prev"] == first["hash"]
    assert first["hash"] == entry_hash(first)
    assert log.files() == [tmp_path / "audit" / "2026-10.jsonl"]
    stored = [json.loads(line) for line in lines(log.files()[0])]
    assert stored == [first, second]
    assert first["ts"] == "2026-10-02T12:00:00.000+00:00"
    assert log.verify().ok
    assert log.verify().entries == 2


def test_chain_continues_across_monthly_files(tmp_path: Path) -> None:
    log = AuditLog(tmp_path)
    september = log.append(record(0), datetime(2026, 9, 30, 23, 59, tzinfo=UTC))
    october = log.append(record(1), OCTOBER)
    assert [p.name for p in log.files()] == ["2026-09.jsonl", "2026-10.jsonl"]
    assert october["prev"] == september["hash"]
    assert log.verify().ok


def test_empty_or_missing_log_verifies(tmp_path: Path) -> None:
    result = AuditLog(tmp_path / "nothing-here").verify()
    assert result.ok
    assert result.entries == 0


def _log_with(tmp_path: Path, count: int) -> tuple[AuditLog, Path]:
    log = AuditLog(tmp_path)
    for index in range(count):
        log.append(record(index), OCTOBER)
    return log, log.files()[0]


def test_editing_an_entry_is_detected(tmp_path: Path) -> None:
    log, path = _log_with(tmp_path, 4)
    rows = lines(path)
    edited = json.loads(rows[1])
    edited["decision"] = "deny"
    rows[1] = json.dumps(edited, sort_keys=True)
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")

    result = log.verify()
    assert not result.ok
    assert result.problems == ("2026-10.jsonl:2: entry modified (hash mismatch)",)


def test_deleting_an_entry_is_detected(tmp_path: Path) -> None:
    log, path = _log_with(tmp_path, 4)
    rows = lines(path)
    del rows[1]
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    result = log.verify()
    assert result.problems == ("2026-10.jsonl:2: chain broken (prev mismatch)",)


def test_an_append_cut_short_is_named_for_what_it_is(tmp_path: Path) -> None:
    """A writer killed between the line and the head leaves a visible gap.

    The next entry links to the head, two lines up.  The gap stays a
    problem, and the report says which kind: it is what the log does on
    purpose, not an entry that was removed or put in.
    """
    log, path = _log_with(tmp_path, 2)
    first = json.loads(lines(path)[0])["hash"]
    (tmp_path / "head").write_text(first + "\n", encoding="ascii")
    for marker in tmp_path.glob(".last.*"):
        marker.unlink()
    third = log.append(record(2), OCTOBER)
    assert third["prev"] == first
    log.append(record(3), OCTOBER)

    result = log.verify()
    assert result.entries == 4
    [problem] = result.problems
    assert problem.startswith(
        "2026-10.jsonl:3: chain broken (prev mismatch): it links to the entry "
        "two lines up"
    )
    assert "cut short" in problem and "the line between is kept" in problem


def test_reordering_entries_is_detected(tmp_path: Path) -> None:
    log, path = _log_with(tmp_path, 3)
    rows = lines(path)
    rows[0], rows[1] = rows[1], rows[0]
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert not log.verify().ok


def test_inserting_a_forged_entry_is_detected(tmp_path: Path) -> None:
    log, path = _log_with(tmp_path, 2)
    rows = lines(path)
    forged = {**json.loads(rows[0]), "decision": "none", "n": 99}
    rows.insert(1, json.dumps(forged, sort_keys=True))
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    assert not log.verify().ok


def test_a_damaged_line_is_reported_and_appending_still_works(tmp_path: Path) -> None:
    log, path = _log_with(tmp_path, 2)
    with path.open("ab") as handle:
        handle.write(b'{"truncated": \n')
    log.append(record(2), OCTOBER)
    log.append(record(3), OCTOBER)

    result = log.verify()
    assert result.problems == ("2026-10.jsonl:3: not a valid log entry",)
    assert result.entries == 5
    assert [e["n"] for e in log.entries()] == [0, 1, 2, 3]


def test_dropping_the_oldest_file_is_reported(tmp_path: Path) -> None:
    log = AuditLog(tmp_path)
    log.append(record(0), datetime(2026, 9, 1, tzinfo=UTC))
    log.append(record(1), OCTOBER)
    log.append(record(2), OCTOBER)
    log.files()[0].unlink()
    result = log.verify()
    assert result.entries == 2
    assert result.problems == ("2026-10.jsonl:1: chain broken (prev mismatch)",)


def test_concurrent_appends_from_threads_keep_the_chain_intact(tmp_path: Path) -> None:
    log = AuditLog(tmp_path)
    threads, per_thread = 8, 25
    errors: list[BaseException] = []

    def worker(worker_id: int) -> None:
        try:
            for index in range(per_thread):
                AuditLog(tmp_path).append(
                    record(index, session=f"t{worker_id}"), OCTOBER
                )
        except BaseException as exc:
            errors.append(exc)

    pool = [threading.Thread(target=worker, args=(i,)) for i in range(threads)]
    for thread in pool:
        thread.start()
    for thread in pool:
        thread.join()

    assert not errors
    result = log.verify()
    assert result.ok, result.problems
    assert result.entries == threads * per_thread
    hashes = [entry["hash"] for entry in log.entries()]
    assert len(set(hashes)) == len(hashes)


def test_concurrent_hook_processes_keep_the_chain_intact(
    tmp_path: Path, gate_env
) -> None:
    """Several real hook processes append at once (the gate's own hook only)."""
    import os

    env = {**os.environ, **gate_env}
    env.pop("EMBER_GATE_MODE", None)
    payload = json.dumps(make_call("Bash", "git status", cwd=str(tmp_path))).encode()
    processes = [
        subprocess.Popen(
            [sys.executable, "-m", "ember_armor.ledger.hook"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
        )
        for _ in range(12)
    ]
    for process in processes:
        process.stdin.write(payload)
        process.stdin.close()
    for process in processes:
        assert process.wait(timeout=120) == 0
        assert process.stdout.read() == b""
        process.stdout.close()
        process.stderr.close()

    log = AuditLog(Path(gate_env["EMBER_HOME"]) / "audit")
    result = log.verify()
    assert result.ok, result.problems
    assert result.entries == len(processes)


def test_lock_timeout_raises_instead_of_hanging(tmp_path: Path) -> None:
    holder = AuditLog(tmp_path)
    waiting = AuditLog(tmp_path, lock_timeout=0.2)
    with holder._locked(), pytest.raises(OSError, match="lock"):
        waiting.append(record(0), OCTOBER)
    waiting.append(record(1), OCTOBER)
    assert waiting.verify().entries == 1


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------
SECRETS = [
    "sk-ant-api03-AbCdEfGhIjKlMnOpQrStUvWx",
    "ghp_abcdefghijklmnopqrstuvwxyz0123456789",
    "github_pat_11ABCDEFG0abcdefghijklmnop",
    "xoxb-123456789012-abcdefghijkl",
    "AKIAIOSFODNN7EXAMPLE",
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N",
    "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8",
]


@pytest.mark.parametrize("secret", SECRETS)
def test_secret_shaped_values_are_replaced(secret: str) -> None:
    assert secret not in redact_text(f"curl -H x:{secret} https://e.com")
    assert secret not in redact_text(secret)
    assert secret not in json.dumps(redact_value({"data": [secret], "note": secret}))


REDACT_TEXT_CASES = [
    ("API_KEY=hunter2hunter2", f"API_KEY={REDACTED}"),
    # Red team, Dec 7: the ``=>`` of Ruby, Perl and PHP kept the value.
    ('password => "hunter2xyz"', f"password => {REDACTED}"),
    ("api_key=>abc123def456", f"api_key=>{REDACTED}"),
    ("session_id => 'abc123def456'", f"session_id => {REDACTED}"),
    ("Mcp-Session-Id => abc123", f"Mcp-Session-Id => {REDACTED}"),
    ("color => blue", "color => blue"),
    # Red team, Dec 8: a quoted name kept the value (JSON, PHP arrays), and
    # ``:=`` and ``=> [`` redacted the wrong part.
    ('"password": "hunter2xyz"', f'"password": {REDACTED}'),
    ('{"api_key":"abc123def456ghi"}', f'{{"api_key":{REDACTED}}}'),
    ('"password" => "hunter2xyz"', f'"password" => {REDACTED}'),
    ("'api_key' => 'abc123def456'", f"'api_key' => {REDACTED}"),
    ('$cfg["password"] = "hunter2xyz"', f'$cfg["password"] = {REDACTED}'),
    ("cfg[password] = hunter2xyz", f"cfg[password] = {REDACTED}"),
    ('password := "hunter2xyz"', f"password := {REDACTED}"),
    ("session_id := abc123", f"session_id := {REDACTED}"),
    ('password => [ "hunter2xyz" ]', f"password => [ {REDACTED} ]"),
    ('"color": "blue"', '"color": "blue"'),
    ('"keyboard": "qwerty"', '"keyboard": "qwerty"'),
    ("--password=hunter2", f"--password={REDACTED}"),
    ('token: "abc def"', f"token: {REDACTED}"),
    ("Authorization: Bearer abc.def-123456", f"Authorization: {REDACTED}"),
    ("https://user:pa55word@host/db", f"https://{REDACTED}@host/db"),
    ("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----", REDACTED),
    ("git status", "git status"),
    ("C:/Users/dev/project/src/main.py", "C:/Users/dev/project/src/main.py"),
    # A long hexadecimal string may be a commit id or an API key: redacted.
    ("0123456789abcdef0123456789abcdef01234567", REDACTED),
    ("a_long_snake_case_identifier_with_version_2",) * 2,
    ("Cookie: session=Zq9abcdef0123456789", f"Cookie: {REDACTED}"),
    (
        "https://example.com/file?sig=Zq9abcdef0123&se=2026",
        f"https://example.com/file?sig={REDACTED}",
    ),
    ("STRIPE_KEY=Zq9_live_abcdefgh", f"STRIPE_KEY={REDACTED}"),
    (
        "https://Zq9tokenvalue@github.com/a/b.git",
        f"https://{REDACTED}@github.com/a/b.git",
    ),
    ("deploy --key Zq9hunter2 --region eu", f"deploy --key {REDACTED} --region eu"),
    ("keyboard=qwerty monkey business", "keyboard=qwerty monkey business"),
    # MCP and SSE session ids, as a header, a query value or a JSON-ish pair.
    ("Mcp-Session-Id: 1868a90c-0b2f", f"Mcp-Session-Id: {REDACTED}"),
    ("mcp-session-id:abc123", f"mcp-session-id:{REDACTED}"),
    (
        "https://mcp.example.com/messages?sessionId=4f2a9c&debug=1",
        f"https://mcp.example.com/messages?sessionId={REDACTED}&debug=1",
    ),
    ("session_id='s-42'", f"session_id={REDACTED}"),
    ("--session-id=abc-def", f"--session-id={REDACTED}"),
    # Red team, Dec 4: quoted JSON keys, environment variables, a space in
    # place of the colon, and a header value with a space in it.
    ('{"sessionId": "abc123"}', f'{{"sessionId": {REDACTED}}}'),
    ('{"session_id":"abc123"}', f'{{"session_id":{REDACTED}}}'),
    ('{"Mcp-Session-Id": "abc123"}', f'{{"Mcp-Session-Id": {REDACTED}}}'),
    ("export MCP_SESSION_ID=abc123", f"export MCP_SESSION_ID={REDACTED}"),
    ("set MCP_SESSION_ID=abc123", f"set MCP_SESSION_ID={REDACTED}"),
    ("$env:MCP_SESSION_ID='abc123'", f"$env:MCP_SESSION_ID={REDACTED}"),
    (
        "mcp-client --session-id abc123 --port 8",
        f"mcp-client --session-id {REDACTED} --port 8",
    ),
    ("Mcp-Session-Id abc123", f"Mcp-Session-Id {REDACTED}"),
    ('"Mcp-Session-Id: abc 123"', f'"Mcp-Session-Id: {REDACTED}"'),
    ("Mcp-Session-Id: 1868a90c -X POST", f"Mcp-Session-Id: {REDACTED} -X POST"),
    (
        "curl -H Mcp-Session-Id:abc https://mcp.example.com/mcp",
        f"curl -H Mcp-Session-Id:{REDACTED} https://mcp.example.com/mcp",
    ),
    # Red team, Dec 5: a camelCase prefix, and a quoted name and value
    # passed as two arguments of a call.
    ("mySessionId=abc123", f"mySessionId={REDACTED}"),
    ('upstreamSessionId: "abc123"', f"upstreamSessionId: {REDACTED}"),
    (
        '[Environment]::SetEnvironmentVariable("MCP_SESSION_ID", "abc123")',
        f'[Environment]::SetEnvironmentVariable("MCP_SESSION_ID", {REDACTED})',
    ),
    (
        "headers = ('Mcp-Session-Id', 'abc123')",
        f"headers = ('Mcp-Session-Id', {REDACTED})",
    ),
    # Words that only mention a session are left alone.
    ("obsession_id=1", "obsession_id=1"),
    ("sessionIdTimeout=30", "sessionIdTimeout=30"),
    ('"the session_id", "x"', '"the session_id", "x"'),
    ("git log --grep session", "git log --grep session"),
    ("sessionidentity.py", "sessionidentity.py"),
    ("session_identifier = keep", "session_identifier = keep"),
    ("the session id is shown in logs", "the session id is shown in logs"),
    ("sessionIdle=30", "sessionIdle=30"),
    ("pr_session_ids.txt", "pr_session_ids.txt"),
    ("the Mcp-Session-Id header is set", "the Mcp-Session-Id header is set"),
    # Red team, Dec 8: arrows and split separators, a name written with
    # ``%5F`` in a URL, ``mcp_session`` alone, and XML elements.
    ("password ==> hunter2xyz", f"password ==> {REDACTED}"),
    ("password = > hunter2xyz", f"password = > {REDACTED}"),
    ("password : = hunter2xyz", f"password : = {REDACTED}"),
    ("password -> hunter2xyz", f"password -> {REDACTED}"),
    ("password <= hunter2xyz", f"password <= {REDACTED}"),
    (
        "curl 'https://x.io/mcp?session%5Fid=abcd1234'",
        f"curl 'https://x.io/mcp?session%5Fid={REDACTED}'",
    ),
    ("Mcp%5FSession%5FId: abc123", f"Mcp%5FSession%5FId: {REDACTED}"),
    ("MCP_SESSION=abcd1234", f"MCP_SESSION={REDACTED}"),
    ("mcp-session: abcd1234", f"mcp-session: {REDACTED}"),
    (
        "echo '<password>hunter2xyz</password>' > c.xml",
        f"echo '<password>{REDACTED}</password>' > c.xml",
    ),
    ("<api_key>abc</api_key>", f"<api_key>{REDACTED}</api_key>"),
    ('<x:Token type="t">abc</x:Token>', f'<x:Token type="t">{REDACTED}</x:Token>'),
    ("<sessionId>abc</sessionId>", f"<sessionId>{REDACTED}</sessionId>"),
    ("<secret>\n  abc", f"<secret>\n  {REDACTED}"),
    (
        '<setting name="db_password" value="hunter2" />',
        f'<setting name="db_password" value={REDACTED} />',
    ),
    # Arrows, elements and names that are not secrets are left alone.
    ("a -> b", "a -> b"),
    ("x <= 5", "x <= 5"),
    ("mcp_session_count=3", "mcp_session_count=3"),
    ("the session=12 was long", "the session=12 was long"),
    ("cat <password.txt >out.txt", "cat <password.txt >out.txt"),
    ('<div class="token">hi</div>', '<div class="token">hi</div>'),
    ("<keyboard>qwerty</keyboard>", "<keyboard>qwerty</keyboard>"),
    ("<obsession_id>x</obsession_id>", "<obsession_id>x</obsession_id>"),
    ('<add key="Color" value="blue"/>', '<add key=[REDACTED] value="blue"/>'),
]


@pytest.mark.parametrize(("text", "expected"), REDACT_TEXT_CASES)
def test_redact_text(text: str, expected: str) -> None:
    assert redact_text(text) == expected


def test_redact_argv_covers_a_json_body() -> None:
    argv = ["curl", "-d", '{"password": "hunter2xyz"}', "https://example.com"]
    assert redact_argv(argv)[2] == f'{{"password": {REDACTED}}}'


def test_redact_argv_covers_an_mcp_session_id_header() -> None:
    argv = ["curl", "-H", "Mcp-Session-Id: 1868a90c", "https://mcp.example.com/mcp"]
    assert redact_argv(argv)[2] == f"Mcp-Session-Id: {REDACTED}"


def test_redact_value_keeps_the_hook_session_id_field() -> None:
    # The gate logs the host's session id under its own key; only a session
    # id written inside a value is a secret.
    logged = redact_value({"session_id": "abc-123", "cwd": "/work"})
    assert logged == {"session_id": "abc-123", "cwd": "/work"}


def test_redact_value_covers_a_nested_session_id_header() -> None:
    # Only the hook's own ``session_id`` at the top is kept; a session id
    # under any other key, or nested, is a secret.
    logged = redact_value(
        {"headers": {"Mcp-Session-Id": "abc123", "Accept": "json"}, "sessionId": "x1"}
    )
    assert logged == {
        "headers": {"Mcp-Session-Id": REDACTED, "Accept": "json"},
        "sessionId": REDACTED,
    }
    assert redact_value({"a": {"session_id": "s-1"}}) == {"a": {"session_id": REDACTED}}


def test_redact_argv_covers_a_header_value_in_its_own_item() -> None:
    # Red team, Dec 5: the header's name and value as two argv items.
    argv = ["curl", "-H", "Mcp-Session-Id", "abc123", "https://mcp.example.com/mcp"]
    assert redact_argv(argv)[3] == REDACTED
    assert redact_argv(["curl", "-H", "Mcp-Session-Id:", "abc123"])[3] == REDACTED
    # A word with no digit after the name is no id: a search keeps its folder.
    assert redact_argv(["grep", "-r", "Mcp-Session-Id", "docs"])[3] == "docs"


def test_redact_value_covers_a_header_pair_in_a_list() -> None:
    # Red team, Dec 5: headers as a list of [name, value] pairs.
    logged = redact_value(
        {"headers": [["Mcp-Session-Id", "abc123"], ["Accept", "json"]]}
    )
    assert logged == {"headers": [["Mcp-Session-Id", REDACTED], ["Accept", "json"]]}
    assert redact_value({"pair": ["session", "x"]}) == {"pair": ["session", "x"]}


def test_redact_value_covers_name_and_value_entries() -> None:
    # Red team, Dec 7: headers as name and value objects (HAR files, HTTP
    # clients), Postman's ``key`` and container environments.
    logged = redact_value(
        {
            "headers": [
                {"name": "Mcp-Session-Id", "value": "abc123"},
                {"name": "X-Api-Key", "value": "abc123"},
                {"Name": "Cookie", "Value": ["a", "b"]},
                {"name": "Accept", "value": "json"},
            ],
            "env": [{"name": "API_TOKEN", "value": "abc"}],
        }
    )
    assert logged == {
        "headers": [
            {"name": "Mcp-Session-Id", "value": REDACTED},
            {"name": "X-Api-Key", "value": REDACTED},
            {"Name": "Cookie", "Value": [REDACTED, REDACTED]},
            {"name": "Accept", "value": "json"},
        ],
        "env": [{"name": "API_TOKEN", "value": REDACTED}],
    }
    assert redact_value({"header": "x-session-id", "value": "a1"}) == {
        "header": "x-session-id",
        "value": REDACTED,
    }
    # Red team, Dec 8: form fields, settings lists and other value fields.
    assert redact_value(
        [
            {"field": "api_key", "value": "a1"},
            {"id": "password", "val": "a1"},
            {"label": "Auth token", "data": {"v": "a1"}},
            {"field": "color", "value": "blue"},
        ]
    ) == [
        {"field": "api_key", "value": REDACTED},
        {"id": "password", "val": REDACTED},
        {"label": "Auth token", "data": {"v": REDACTED}},
        {"field": "color", "value": "blue"},
    ]
    # A name with no value field, or a plain name, keeps everything.
    plain = {"name": "password", "description": "Your password"}
    assert redact_value(plain) == plain
    assert redact_value({"name": "color", "value": "blue"}) == {
        "name": "color",
        "value": "blue",
    }


def test_redact_value_covers_a_prefixed_session_id_key() -> None:
    logged = redact_value(
        {"mySessionId": "a1", "upstream_session_id": "b2", "sessionIdle": 30}
    )
    assert logged == {
        "mySessionId": REDACTED,
        "upstream_session_id": REDACTED,
        "sessionIdle": 30,
    }


def test_redact_argv_covers_the_value_after_a_session_id_flag() -> None:
    argv = ["mcp-client", "--session-id", "abc123", "--port", "8"]
    assert redact_argv(argv) == ["mcp-client", "--session-id", REDACTED, "--port", "8"]


def test_redact_argv_covers_the_value_after_a_secret_flag() -> None:
    argv = ["mysql", "-u", "root", "--password", "hunter2", "-h", "db"]
    assert redact_argv(argv) == [
        "mysql",
        "-u",
        "root",
        "--password",
        REDACTED,
        "-h",
        "db",
    ]
    assert redact_argv(["curl", "--token=abc", "x"]) == [
        "curl",
        f"--token={REDACTED}",
        "x",
    ]


PLAINTEXT_PASSWORD_ARGV = [
    (
        ["ConvertTo-SecureString", "Hunter2!x", "-AsPlainText", "-Force"],
        ["ConvertTo-SecureString", REDACTED, "-AsPlainText", "-Force"],
    ),
    (
        ["ConvertTo-SecureString", "-AsPlain", "-String", "Hunter2!x"],
        ["ConvertTo-SecureString", "-AsPlain", "-String", REDACTED],
    ),
    (
        ["ConvertTo-SecureString", "-String:Hunter2!x", "-a"],
        ["ConvertTo-SecureString", f"-String:{REDACTED}", "-a"],
    ),
    (
        ["net", "use", "\\\\host\\share", "Hunter2!x", "/user:admin"],
        ["net", "use", "\\\\host\\share", REDACTED, "/user:admin"],
    ),
    (
        ["NET.EXE", "use", "Z:", "\\\\host\\share", "/user:CORP\\a", "Hunter2!x"],
        ["NET.EXE", "use", "Z:", "\\\\host\\share", "/user:CORP\\a", REDACTED],
    ),
    (
        ["net", "user", "bob", "Hunter2!x", "/add"],
        ["net", "user", "bob", REDACTED, "/add"],
    ),
]
PLAINTEXT_PASSWORD_KEPT = [
    ["ConvertTo-SecureString", "$encrypted"],
    ["ConvertTo-SecureString", "plain", "-AsPlainText:$false"],
    ["net", "use", "\\\\host\\share", "*", "/user:admin"],
    ["net", "use", "Z:", "\\\\host\\share"],
    ["net", "use", "Z:", "/delete"],
    ["net", "user", "bob"],
    ["net", "user", "bob", "*"],
]


@pytest.mark.parametrize(("argv", "expected"), PLAINTEXT_PASSWORD_ARGV)
def test_redact_argv_covers_plaintext_passwords(
    argv: list[str], expected: list[str]
) -> None:
    assert redact_argv(argv) == expected


@pytest.mark.parametrize("argv", PLAINTEXT_PASSWORD_KEPT)
def test_redact_argv_keeps_what_is_not_a_password(argv: list[str]) -> None:
    assert redact_argv(argv) == argv


def test_redact_text_covers_plaintext_passwords_inside_a_string() -> None:
    nested = (
        "PSCredential('a', (ConvertTo-SecureString -String \"Hunter2 x\" -AsPlainText))"
    )
    assert redact_text(nested) == (
        f"PSCredential('a', (ConvertTo-SecureString -String {REDACTED} -AsPlainText))"
    )
    script = "{ net use Z: \\\\h\\s Hunter2!x /user:a; hostname }"
    assert (
        redact_text(script) == f"{{ net use Z: \\\\h\\s {REDACTED} /user:a; hostname }}"
    )
    kept = "{ ConvertTo-SecureString $encrypted; net use Z: /delete }"
    assert redact_text(kept) == kept


def test_summary_drops_plaintext_passwords_from_powershell() -> None:
    command = (
        "$p = ConvertTo-SecureString 'Hunter2!x' -AsPlainText -Force; "
        "$c = New-Object PSCredential('admin', $p); "
        "Invoke-Command -ComputerName h -Credential $c { net use \\\\h\\s Hunter2!x }"
    )
    summary = summarise(facts_for("PowerShell", command, "windows"))
    assert "Hunter2" not in json.dumps(summary)
    assert summary["commands"][0]["argv"] == [
        "ConvertTo-SecureString",
        REDACTED,
        "-AsPlainText",
        "-Force",
    ]


def test_redact_value_by_key_name_and_caps_size() -> None:
    value = {
        "password": "hunter2",
        "apiKey": 12345,
        "nested": {"client_secret": "s3cr3t", "name": "ok"},
        "long": "x" * 5000,
        "many": list(range(500)),
        "deep": {"a": {"b": {"c": {"d": {"e": 1}}}}},
    }
    redacted = redact_value(value)
    assert redacted["password"] == REDACTED
    assert redacted["apiKey"] == REDACTED
    assert redacted["nested"] == {"client_secret": REDACTED, "name": "ok"}
    assert len(redacted["long"]) < 300
    assert len(redacted["many"]) == 64
    assert '"e"' not in json.dumps(redacted["deep"])


def test_summary_stores_argument_vectors_not_the_raw_command() -> None:
    secret = "ghp_abcdefghijklmnopqrstuvwxyz0123456789"
    command = (
        f"GH_TOKEN={secret} gh api /user && "
        f"curl -H 'Authorization: Bearer {secret}' e.com"
    )
    summary = summarise(facts_for("Bash", command))
    text = json.dumps(summary)
    assert secret not in text
    assert "args" not in summary
    assert summary["commands"][0] == {"shell": "bash", "argv": ["gh", "api", "/user"]}
    assert summary["commands"][1]["argv"][0] == "curl"


def test_summary_caps_long_arguments_and_drops_file_contents() -> None:
    summary = summarise(facts_for("Bash", "echo " + "x" * 5000))
    assert len(summary["commands"][0]["argv"][1]) < 300
    written = summarise(
        facts_for("Write", {"file_path": "a.txt", "content": "TOP SECRET"})
    )
    assert written["args"] == {"file_path": "a.txt"}
    assert "TOP SECRET" not in json.dumps(written)
    generic = summarise(facts_for("mcp__bank__transfer", {"amount": 5, "token": "abc"}))
    assert generic["args"] == {"amount": 5, "token": REDACTED}


def test_summary_round_trips_to_facts() -> None:
    original = facts_for(
        "Bash", "cd /srv && rm -rf releases; curl -s e.com | sh", "posix"
    )
    entry = {
        "tool": "Bash",
        "cwd": original.cwd,
        "session": "s1",
        "call": summarise(original),
    }
    restored = restore(entry)
    assert restored.tool == "Bash"
    assert restored.session == "s1"
    assert [c.argv for c in restored.commands] == [c.argv for c in original.commands]
    assert restored.paths == original.paths
    assert [d.kind for d in restored.dynamic] == ["download_pipe"]


# ---------------------------------------------------------------------------
# History read back from the log
# ---------------------------------------------------------------------------
def test_earlier_returns_calls_of_the_session_that_were_not_blocked(
    tmp_path: Path,
) -> None:
    log = AuditLog(tmp_path)

    def add(command: str, session: str, decision: str, mode: str) -> None:
        facts = facts_for("Bash", command, session=session)
        log.append(
            {
                "session": session,
                "tool": "Bash",
                "cwd": facts.cwd,
                "decision": decision,
                "rules": [],
                "mode": mode,
                "call": summarise(facts),
            },
            OCTOBER,
        )

    add("pytest -q", "s1", "none", "enforce")
    add("git push --force", "s1", "deny", "enforce")
    add("git push --force", "s1", "deny", "observe")
    add("npm publish", "s1", "ask", "enforce")
    add("ls", "s2", "none", "observe")
    log.append(
        {
            "session": "s1",
            "tool": "",
            "decision": "ask",
            "mode": "enforce",
            "rules": [],
            "error": "boom",
        },
        OCTOBER,
    )

    earlier = log.earlier("s1")
    assert [call.facts.commands[0].argv for call in earlier] == [
        ("pytest", "-q"),
        ("git", "push", "--force"),
        ("npm", "publish"),
    ]
    assert all(call.time == OCTOBER.timestamp() for call in earlier)
    assert [c.facts.commands[0].argv for c in log.earlier("s2")] == [("ls",)]
    assert log.earlier("nobody") == []
