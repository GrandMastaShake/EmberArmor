"""Audit log: a killed writer leaves no gap, and a known break can be acknowledged."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ember_armor.ledger import cli
from ember_armor.ledger.audit import HEAD_NAME, AcknowledgeError, AuditLog
from tests.ledger.test_audit import OCTOBER, lines, record


def _log_with(directory: Path, count: int) -> tuple[AuditLog, Path]:
    log = AuditLog(directory)
    for index in range(count):
        log.append(record(index), OCTOBER)
    return log, directory / "2026-10.jsonl"


def _drop_markers(directory: Path) -> None:
    for marker in directory.glob(".last.*"):
        marker.unlink()


def _cut_short(directory: Path) -> str:
    """Make the log look as an old writer killed after its line left it.

    ``head`` names the entry before the last one, which is what the
    single-hash ``head`` of earlier versions held then.
    """
    path = directory / "2026-10.jsonl"
    before_last = json.loads(lines(path)[-2])["hash"]
    (directory / HEAD_NAME).write_text(before_last + "\n", encoding="ascii")
    _drop_markers(directory)
    return before_last


def test_head_is_one_fixed_length_record(tmp_path: Path) -> None:
    log, path = _log_with(tmp_path, 2)
    raw = (tmp_path / HEAD_NAME).read_bytes()
    assert len(raw) == 130
    assert raw.split() == [json.loads(lines(path)[-1])["hash"].encode()]


def test_a_writer_killed_after_its_line_leaves_no_gap(tmp_path: Path) -> None:
    """``head`` still pending: the line was written, then the writer died."""
    log, path = _log_with(tmp_path, 2)
    first, second = (json.loads(row)["hash"] for row in lines(path))
    (tmp_path / HEAD_NAME).write_text(f"{first} {second}\n", encoding="ascii")
    _drop_markers(tmp_path)
    assert log.verify().ok
    third = log.append(record(2), OCTOBER)
    assert third["prev"] == second
    assert log.verify().ok


def test_a_writer_killed_before_its_line_leaves_no_gap(tmp_path: Path) -> None:
    """``head`` pending for an entry that never reached the file."""
    log, path = _log_with(tmp_path, 2)
    second = json.loads(lines(path)[-1])["hash"]
    (tmp_path / HEAD_NAME).write_text(f"{second} {'f' * 64}\n", encoding="ascii")
    _drop_markers(tmp_path)
    assert log.verify().ok
    third = log.append(record(2), OCTOBER)
    assert third["prev"] == second
    assert log.verify().ok


def test_removing_the_last_entry_after_a_finished_append_is_still_reported(
    tmp_path: Path,
) -> None:
    log, path = _log_with(tmp_path, 3)
    rows = lines(path)
    path.write_text("\n".join(rows[:-1]) + "\n", encoding="utf-8")
    _drop_markers(tmp_path)
    assert any(p.startswith("head:") for p in log.verify().problems)
    log.append(record(3), OCTOBER)
    assert "2026-10.jsonl:3: chain broken (prev mismatch)" in log.verify().problems


def test_a_known_break_is_listed_as_known_and_the_log_verifies(tmp_path: Path) -> None:
    log, path = _log_with(tmp_path, 2)
    _cut_short(tmp_path)
    log.append(record(2), OCTOBER)
    before = path.read_bytes()
    [problem] = log.verify().problems
    assert problem.startswith("2026-10.jsonl:3: chain broken")

    entry = log.acknowledge("2026-10.jsonl:3", "writer killed by a timeout", OCTOBER)

    assert path.read_bytes().startswith(before)  # nothing earlier changed
    assert entry["event"] == "known-break"
    assert entry["line_hash"] == json.loads(lines(path)[2])["hash"]
    result = log.verify()
    assert result.ok
    assert result.known == (problem,)
    assert result.entries == 4


def test_an_acknowledgement_covers_only_its_own_line(tmp_path: Path) -> None:
    log, path = _log_with(tmp_path, 2)
    _cut_short(tmp_path)
    log.append(record(2), OCTOBER)
    log.acknowledge("2026-10.jsonl:3", "understood", OCTOBER)
    _cut_short(tmp_path)
    log.append(record(3), OCTOBER)
    result = log.verify()
    assert len(result.known) == 1
    [problem] = result.problems
    assert problem.startswith("2026-10.jsonl:5: chain broken")


def test_an_acknowledgement_does_not_survive_the_line_being_replaced(
    tmp_path: Path,
) -> None:
    """It names the line's hash: a different entry at that place is not covered."""
    log, path = _log_with(tmp_path, 2)
    _cut_short(tmp_path)
    log.append(record(2), OCTOBER)
    log.acknowledge("2026-10.jsonl:3", "understood", OCTOBER)
    rows = lines(path)
    forged = json.loads(rows[2])
    forged["n"] = 99
    from ember_armor.ledger.audit import entry_hash

    forged["hash"] = entry_hash(forged)
    rows[2] = json.dumps(forged, sort_keys=True)
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    result = log.verify()
    assert not result.ok
    assert any(p.startswith("2026-10.jsonl:3: chain broken") for p in result.problems)


def test_a_tampered_acknowledgement_is_not_honoured(tmp_path: Path) -> None:
    log, path = _log_with(tmp_path, 2)
    _cut_short(tmp_path)
    log.append(record(2), OCTOBER)
    log.acknowledge("2026-10.jsonl:3", "understood", OCTOBER)
    rows = lines(path)
    ack = json.loads(rows[3])
    ack["note"] = "edited"
    rows[3] = json.dumps(ack, sort_keys=True)
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    result = log.verify()
    assert result.known == ()
    assert any("hash mismatch" in p for p in result.problems)
    assert any(p.startswith("2026-10.jsonl:3: chain broken") for p in result.problems)


@pytest.mark.parametrize("at", ["2026-10.jsonl:2", "2026-10.jsonl:99", "nope"])
def test_only_a_broken_link_can_be_acknowledged(tmp_path: Path, at: str) -> None:
    log, _ = _log_with(tmp_path, 3)
    with pytest.raises(AcknowledgeError):
        log.acknowledge(at, "nothing there")


def test_a_hash_mismatch_cannot_be_acknowledged(tmp_path: Path) -> None:
    log, path = _log_with(tmp_path, 3)
    rows = lines(path)
    edited = json.loads(rows[1])
    edited["n"] = 42
    rows[1] = json.dumps(edited, sort_keys=True)
    path.write_text("\n".join(rows) + "\n", encoding="utf-8")
    with pytest.raises(AcknowledgeError):
        log.acknowledge("2026-10.jsonl:2", "no")


def test_a_break_is_acknowledged_once(tmp_path: Path) -> None:
    log, _ = _log_with(tmp_path, 2)
    _cut_short(tmp_path)
    log.append(record(2), OCTOBER)
    log.acknowledge("2026-10.jsonl:3", "understood", OCTOBER)
    with pytest.raises(AcknowledgeError, match="already"):
        log.acknowledge("2026-10.jsonl:3", "again", OCTOBER)


def test_cli_acknowledge_then_verify(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("EMBER_HOME", str(tmp_path))
    audit = tmp_path / "audit"
    log, _ = _log_with(audit, 2)
    _cut_short(audit)
    log.append(record(2), datetime(2026, 10, 3, tzinfo=UTC))

    assert cli.main(["log", "verify"]) == 1
    capsys.readouterr()
    assert cli.main(["log", "acknowledge", "2026-10.jsonl:3", "--note", "killed"]) == 0
    assert "acknowledged 2026-10.jsonl:3" in capsys.readouterr().out
    assert cli.main(["log", "verify"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0].startswith("known: 2026-10.jsonl:3: chain broken")
    assert out[-1] == "4 entries checked: ok (1 known break(s))"
    assert cli.main(["log", "acknowledge", "2026-10.jsonl:1", "--note", "x"]) == 1
