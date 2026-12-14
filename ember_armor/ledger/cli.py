"""``ember-gate`` command line.

Subcommands: ``check``, ``rules list|add|confirm|remove``, ``lint``,
``log tail|verify|stats``, ``replay``, ``draft``, ``hook`` (``--event pre-tool-use``,
``post-tool-use`` or ``session-start``), ``install claude-code --print`` and
``tripwire plant|new|list|clear``.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from datetime import UTC, date, datetime
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

from ember_armor.ledger import hook, store
from ember_armor.ledger.config import MODES, ConfigError, rule_exceptions
from ember_armor.ledger.exceptions import RuleException
from ember_armor.ledger.gate import (
    IN_DECISION,
    REMINDED,
    GateResult,
    audit_log,
    check,
    configured_shell_tools,
)
from ember_armor.ledger.model import LedgerError, exceptable, parse_predicate

EXIT_OK = 0
EXIT_ERROR = 1
EXIT_USAGE = 2
EXIT_NO_SOLVER = 3
#: Interpreter arguments of the hook: isolated mode, then the hook's entry
#: point run with ``-c``, which skips ``runpy`` and saves 10 to 20 ms a
#: call over ``-m ember_armor.ledger.hook`` (which still works).
HOOK_ARGS = (
    "-I",
    "-c",
    "import sys; from ember_armor.ledger.hook import main; "
    "raise SystemExit(main(sys.argv[1:]))",
)
#: The same for the summary at the start of a session.
SESSION_ARGS = (*HOOK_ARGS, "--event", hook.SESSION_START)
#: The same for the tripwire check of a tool's output.
POST_ARGS = (*HOOK_ARGS, "--event", hook.POST_TOOL_USE)


def _print_json(value: Any) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=True, default=str))


# ---------------------------------------------------------------------------
# check
# ---------------------------------------------------------------------------
def _call_from_args(args: argparse.Namespace) -> Any:
    if args.command is None and args.input is None:
        return json.loads(sys.stdin.read())
    tool_input = json.loads(args.input) if args.input else {"command": args.command}
    return {
        "session_id": args.session,
        "cwd": args.cwd or os.getcwd(),
        "tool_name": args.tool,
        "tool_input": tool_input,
    }


def _in_each_mode(call: Any, result: GateResult) -> dict[str, GateResult]:
    """The same dry run in every mode (*result* is the configured one)."""
    results = {}
    for mode in MODES:
        env = {**os.environ, "EMBER_GATE_MODE": mode}
        same = mode == result.mode
        results[mode] = result if same else check(call, env=env, record=False)
    return results


def _prints(result: GateResult) -> str:
    """What the hook prints for *result*: ``nothing``, a decision or a reminder."""
    if result.blocking:
        return "decision"
    return "reminder" if result.reminder and result.reminder.text else "nothing"


def _to_agent(result: GateResult) -> str:
    """One line: what the hook prints, and which rules stay in the log."""
    if result.mode == "observe":
        return "nothing is printed"
    told = result.delivery()

    def having(status: str) -> str:
        return ", ".join(rule for rule, state in told.items() if state == status)

    printed = _prints(result)
    if printed == "decision":
        line = f"the host is told to {result.decision.effect}"
        line += f", quoting {having(IN_DECISION)}" if having(IN_DECISION) else ""
    elif printed == "reminder":
        line = f"a reminder quoting {having(REMINDED)}"
    else:
        line = "nothing is printed"
    logged = [
        f"{rule} ({state.partition(': ')[2]})"
        for rule, state in told.items()
        if state not in (REMINDED, IN_DECISION)
    ]
    return f"{line}; logged only: {', '.join(logged)}" if logged else line


def _cmd_check(args: argparse.Namespace) -> int:
    """Dry run: evaluate a call and print the decision.  Nothing is logged.

    When a rule fired, what the hook would print in each mode is shown too.
    """
    try:
        call = _call_from_args(args)
    except ValueError as exc:
        print(f"ember-gate: input is not valid JSON: {exc}", file=sys.stderr)
        return EXIT_USAGE
    result = check(call, record=False)
    decision = result.decision
    modes = _in_each_mode(call, result) if decision.fired else {}
    if args.json:
        report = result.report()
        if modes:
            report["by_mode"] = {
                mode: {
                    "decision": other.decision.effect,
                    "prints": _prints(other),
                    "reminder": other.report()["reminder"],
                    "delivery": other.delivery(),
                }
                for mode, other in modes.items()
            }
        _print_json(report)
        return EXIT_OK
    print(f"decision: {decision.effect} (mode: {result.mode})")
    for rule in decision.fired:
        print(f"  {rule.id} [{rule.effect}] {rule.text} (source: {rule.source})")
    for dropped in decision.excepted:
        print(f"  excepted: {dropped.rule} (reason: {dropped.reason})")
    if decision.possible:
        print(
            "  could apply where the directory is not known: "
            + ", ".join(decision.possible)
        )
    if decision.error:
        print(f"  gate failure: {decision.error}")
    if result.facts and result.facts.dynamic:
        reasons = ", ".join(sorted({d.kind for d in result.facts.dynamic}))
        print(f"  dynamic shell: {reasons}")
    if modes:
        print("  to the agent, by mode:")
        for mode, other in modes.items():
            print(f"    {mode}: {_to_agent(other)}")
        texts = [o.reminder.text for o in modes.values() if o.reminder]
        for text in [text for text in texts if text][:1]:
            print("  reminder text:")
            for line in text.splitlines():
                print(f"    {line}")
    return EXIT_OK


# ---------------------------------------------------------------------------
# rules
# ---------------------------------------------------------------------------
def _target_ledger(args: argparse.Namespace) -> Path:
    """Ledger file an editing command works on."""
    if args.ledger:
        return Path(args.ledger)
    user = store.user_ledger_path(os.environ)
    if args.project:
        found = store.find_project_ledger(os.getcwd())
        if found is not None and found.resolve() != user.resolve():
            return found
        return Path(os.getcwd()) / ".ember" / store.LEDGER_NAME
    override = os.environ.get("EMBER_LEDGER")
    return Path(override) if override else user


def _owner_exceptions() -> tuple[RuleException, ...]:
    """Every exception of ``config.json``, expired ones included."""
    try:
        return rule_exceptions(os.environ)
    except ConfigError as exc:
        raise LedgerError(str(exc)) from exc


def _describe_exception(exception: RuleException) -> str:
    """One line saying where an exception holds, why, and until when."""
    places = [f"under {directory}" for directory in exception.cwd_under]
    places += [f"repository {directory}" for directory in exception.repo_root]
    parts = [" or ".join(places)] if places else []
    if exception.tools:
        parts.append(f"tools {', '.join(exception.tools)}")
    if exception.when is not None:
        parts.append("with a condition")
    until = ""
    if exception.expires is not None:
        past = date.today() > exception.expires
        until = f", {'expired' if past else 'expires'} {exception.expires}"
    return f"{'; '.join(parts)} (reason: {exception.reason}{until})"


def _cmd_rules_list(args: argparse.Namespace) -> int:
    rules = store.load_all(args.cwd or os.getcwd(), os.environ)
    exceptions = _owner_exceptions()

    def excepting(rule_id: str) -> list[RuleException]:
        if not exceptable(rule_id):
            return []
        return [e for e in exceptions if fnmatchcase(rule_id, e.rule)]

    if args.json:
        listed = []
        for rule in rules:
            entry = {**rule.raw, "origin": rule.origin, "confirmed": rule.confirmed}
            found = [dict(exception.raw) for exception in excepting(rule.id)]
            listed.append({**entry, "exceptions": found} if found else entry)
        _print_json(listed)
        return EXIT_OK
    for rule in rules:
        state = "confirmed" if rule.confirmed else "unconfirmed (warn only)"
        if not store.evaluated(rule):
            state = "unconfirmed, not evaluated: it holds a regular expression"
        expires = f", expires {rule.expires}" if rule.expires else ""
        print(f"{rule.id}  [{rule.effect}, {state}{expires}]  ({rule.origin})")
        print(f"    {rule.text}")
        for exception in excepting(rule.id):
            print(f"    exception: {_describe_exception(exception)}")
    unused = [
        e for e in exceptions if not any(fnmatchcase(r.id, e.rule) for r in rules)
    ]
    for exception in unused:
        print(f"exception for {exception.rule}, which names no rule in effect:")
        print(f"    {_describe_exception(exception)}")
    return EXIT_OK


def _rule_from_args(args: argparse.Namespace) -> dict[str, Any]:
    if args.file:
        from_stdin = args.file == "-"
        text = sys.stdin.read() if from_stdin else Path(args.file).read_text("utf-8")
        rule = json.loads(text)
        if not isinstance(rule, dict):
            raise LedgerError("the rule file must contain one JSON object")
        return rule
    missing = [n for n in ("id", "text", "effect") if getattr(args, n) is None]
    if missing or (args.when is None) == (args.require is None):
        raise LedgerError(
            "give --file, or --id, --text, --effect and exactly one of --when/--require"
        )
    key = "when" if args.when is not None else "require"
    rule = {
        "id": args.id,
        "text": args.text,
        "source": args.source or "added with ember-gate rules add",
        "effect": args.effect,
        key: json.loads(args.when if args.when is not None else args.require),
    }
    parse_predicate(rule[key], key)
    applies = {
        "tools": args.tools,
        "cwd_under": args.cwd_under,
        "cwd_not_under": args.cwd_not_under,
        "repo_root": args.repo_root,
    }
    if any(applies.values()):
        rule["applies"] = {k: v for k, v in applies.items() if v}
    if args.expires:
        rule["expires"] = args.expires
    return rule


def _cmd_rules_add(args: argparse.Namespace) -> int:
    path = _target_ledger(args)
    rule = store.add_rule(path, _rule_from_args(args))
    print(f"added {rule.id} to {path} (unconfirmed: it can only warn)")
    print(f"confirm it with: ember-gate rules confirm {rule.id}")
    return EXIT_OK


def _cmd_rules_confirm(args: argparse.Namespace) -> int:
    path = _target_ledger(args)
    if args.project and not args.ledger:
        # A project ledger is confirmed on this machine, not in the repository.
        store.confirm_project_rule(os.environ, path, args.rule_id)
        print(f"confirmed {args.rule_id} of {path} on this machine")
        return EXIT_OK
    store.confirm_rule(path, args.rule_id)
    print(f"confirmed {args.rule_id} in {path}")
    return EXIT_OK


def _cmd_rules_remove(args: argparse.Namespace) -> int:
    path = _target_ledger(args)
    store.remove_rule(path, args.rule_id)
    print(f"removed {args.rule_id} from {path}")
    return EXIT_OK


# ---------------------------------------------------------------------------
# lint
# ---------------------------------------------------------------------------
def _cmd_lint(args: argparse.Namespace) -> int:
    """Check the ledger itself: 0 when clean, 1 with findings, 3 without Z3.

    Stale directory scopes are looked for on the filesystem first; they are
    printed even when the solver is missing, and the exit code is then
    still 3 because the ledger was not fully checked.
    """
    from ember_armor.ledger.lint import (
        SolverUnavailableError,
        finding_data,
        lint,
        stale_scopes,
    )

    rules = store.load_all(args.cwd or os.getcwd(), os.environ)
    findings = stale_scopes(rules, env=os.environ)
    solver = True
    try:
        findings += lint(rules, shell_tools=configured_shell_tools(os.environ))
    except SolverUnavailableError as exc:
        solver = False
        print(f"ember-gate: {exc}", file=sys.stderr)
    if args.json:
        _print_json(
            {
                "rules": len(rules),
                "solver": solver,
                "findings": [finding_data(f) for f in findings],
            }
        )
    else:
        for finding in findings:
            print(f"{finding.kind}: {finding.message}")
        count = f"{len(findings)} finding(s)"
        if solver:
            print(f"{len(rules)} rules checked: {count if findings else 'no findings'}")
        else:
            print(f"{len(rules)} rules checked for stale scopes only: {count}")
    if not solver:
        return EXIT_NO_SOLVER
    return EXIT_ERROR if findings else EXIT_OK


# ---------------------------------------------------------------------------
# log
# ---------------------------------------------------------------------------
def _cmd_log_tail(args: argparse.Namespace) -> int:
    entries = list(audit_log(os.environ).entries())[-args.lines :]
    for entry in entries:
        if args.json:
            print(json.dumps(entry, ensure_ascii=True))
            continue
        if entry.get("event") == "known-break":
            print(
                f"{entry.get('ts', '?')}  known-break  {entry.get('at', '?')}  "
                f"{entry.get('note', '')}"
            )
            continue
        if "event" in entry:
            # A summary printed at the start of a session, not an evaluation.
            announced = ",".join(entry.get("announced", [])) or "-"
            print(
                f"{entry.get('ts', '?')}  {entry['event']}  "
                f"{entry.get('mode', '?'):7}  {entry.get('source', '?')}  "
                f"announced: {announced}"
            )
            continue
        rules = ",".join(entry.get("rules", [])) or "-"
        reminded = entry.get("reminded")
        told = "" if reminded is None else f"  reminded: {','.join(reminded) or '-'}"
        print(
            f"{entry.get('ts', '?')}  {entry.get('decision', '?'):5}  "
            f"{entry.get('mode', '?'):7}  {entry.get('tool', '?')}  {rules}{told}"
        )
    return EXIT_OK


def _cmd_log_verify(args: argparse.Namespace) -> int:
    result = audit_log(os.environ).verify()
    for problem in result.known:
        print(f"known: {problem}")
    for problem in result.problems:
        print(problem)
    status = "ok" if result.ok else f"{len(result.problems)} problem(s)"
    if result.known:
        status += f" ({len(result.known)} known break(s))"
    print(f"{result.entries} entries checked: {status}")
    return EXIT_OK if result.ok else EXIT_ERROR


def _cmd_log_acknowledge(args: argparse.Namespace) -> int:
    from ember_armor.ledger.audit import AcknowledgeError

    try:
        entry = audit_log(os.environ).acknowledge(args.at, args.note)
    except AcknowledgeError as exc:
        print(f"ember-gate: {exc}", file=sys.stderr)
        return EXIT_ERROR
    print(f"acknowledged {entry['at']} (entry {entry['hash'][:12]})")
    return EXIT_OK


def _since(text: str) -> datetime:
    """A ``--since`` value as an aware UTC datetime: a date or an ISO 8601 timestamp."""
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"not a date or an ISO 8601 timestamp: {text!r}"
        ) from None
    return when.replace(tzinfo=UTC) if when.tzinfo is None else when.astimezone(UTC)


def _at_or_after(entry: Mapping[str, Any], since: datetime) -> bool:
    """True when the entry's timestamp is *since* or later.

    An entry without a timestamp that can be read is left out of a filtered
    count.
    """
    try:
        when = datetime.fromisoformat(str(entry["ts"]))
    except (KeyError, ValueError):
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return when >= since


def _cmd_log_stats(args: argparse.Namespace) -> int:
    since: datetime | None = args.since
    counters: dict[str, Counter[str]] = {
        "decision": Counter(),
        "mode": Counter(),
        "tool": Counter(),
        "rule": Counter(),
        "reminded": Counter(),
        "event": Counter(),
    }
    total = 0
    for entry in audit_log(os.environ).entries():
        if since is not None and not _at_or_after(entry, since):
            continue
        total += 1
        if "event" in entry:
            counters["event"][str(entry["event"])] += 1
            continue
        for key in ("decision", "mode", "tool"):
            counters[key][str(entry.get(key, "?"))] += 1
        counters["rule"].update(entry.get("rules", []))
        counters["reminded"].update(entry.get("reminded", []))
    window = {} if since is None else {"since": since.isoformat()}
    if args.json:
        _print_json(
            {**window, "entries": total, **{k: dict(v) for k, v in counters.items()}}
        )
        return EXIT_OK
    if since is not None:
        print(f"since: {since.isoformat()}")
    print(f"entries: {total}")
    for key, counter in counters.items():
        for name, count in counter.most_common(20):
            print(f"  {key:8}  {count:6}  {name}")
    return EXIT_OK


# ---------------------------------------------------------------------------
# replay
# ---------------------------------------------------------------------------
def _cmd_replay(args: argparse.Namespace) -> int:
    """Run recorded tool calls through the ledger and print aggregates."""
    from ember_armor.ledger.replay import render, replay

    report = replay(args.paths, examples=args.examples)
    if args.json:
        _print_json(report.as_dict())
    else:
        print(render(report))
    return EXIT_OK


# ---------------------------------------------------------------------------
# draft
# ---------------------------------------------------------------------------
def _cmd_draft(args: argparse.Namespace) -> int:
    """Propose rules from the standing orders typed into Claude Code sessions.

    Nothing is written without ``--write``, and what is written is stored
    unconfirmed: a drafted rule can do no more than warn until the owner
    confirms it with ``ember-gate rules confirm``.
    """
    from ember_armor.ledger.draft import DEFAULT_TRANSCRIPTS, draft, render

    paths = args.paths or [str(Path(*DEFAULT_TRANSCRIPTS).expanduser())]
    existing = store.load_all(os.getcwd(), os.environ)
    since = args.since.timestamp() if args.since is not None else None
    ask = None
    if args.model:
        from ember_armor.ledger.assist import AssistUnavailableError, asker

        try:
            ask = asker(args.model, limit=args.model_calls)
        except AssistUnavailableError as exc:
            print(f"ember-gate: {exc}", file=sys.stderr)
            return EXIT_ERROR
    try:
        result = draft(paths, since=since, existing=existing, ask=ask)
    except FileNotFoundError as exc:
        print(f"ember-gate: {exc}", file=sys.stderr)
        return EXIT_ERROR
    added: list[str] = []
    if args.write:
        target = _target_ledger(args)
        for proposal in result.proposals:
            if proposal.rule is None or proposal.covered or proposal.duplicate_of:
                continue
            store.add_rule(target, proposal.rule)
            added.append(str(proposal.rule["id"]))
    if args.json:
        _print_json({**result.as_dict(), "added": added})
        return EXIT_OK
    print(render(result))
    if args.write:
        print()
        if added:
            print(f"added {len(added)} rule(s) to {_target_ledger(args)}, unconfirmed:")
            for rule_id in added:
                print(f"  ember-gate rules confirm {rule_id}")
        else:
            print("nothing added: every drafted rule is already in the ledger")
    return EXIT_OK


# ---------------------------------------------------------------------------
# hook / install
# ---------------------------------------------------------------------------
def _with_tripwires(settings: dict[str, Any], post: dict[str, Any]) -> dict[str, Any]:
    """*settings* with the PostToolUse tripwire check added."""
    settings["hooks"]["PostToolUse"] = [{"matcher": "*", "hooks": [post]}]
    return settings


def _cmd_hook(args: argparse.Namespace) -> int:
    return hook.main(["--event", args.event])


def resident_settings(
    env: Mapping[str, str], tripwires: bool = False
) -> dict[str, Any]:
    """Settings snippet with the resident gate as the PreToolUse hook.

    PreToolUse is an HTTP hook: Claude Code posts each call to the resident
    gate and reads the same JSON a command hook would print.  SessionStart
    stays a command hook; it prints the summary and starts the resident gate
    when none answers.  The address is read from ``resident.json`` in the
    Ember home, written here if missing.  The file also names the
    installation the gate runs from: this one, when it is written here or
    names none yet.  Set ``onFailure`` to ``block`` in ``enforce`` mode, so
    a gate that does not answer blocks rather than passes.
    """
    from ember_armor.ledger.resident import TOKEN_HEADER, address, own, owner

    where = address(env, create=True)
    assert where is not None
    if not owner(env):
        own(env)
    python = Path(sys.executable).as_posix()
    check_call = {
        "type": "http",
        "url": f"{where.url}/hook",
        "headers": {TOKEN_HEADER: where.token},
        "timeout": 20,
    }
    summary = {"type": "command", "command": python, "args": [*SESSION_ARGS]}
    settings = {
        "hooks": {
            "PreToolUse": [{"matcher": "*", "hooks": [check_call]}],
            "SessionStart": [{"hooks": [summary]}],
        }
    }
    if tripwires:
        post = {**check_call, "url": f"{where.url}/post-tool-use"}
        return _with_tripwires(settings, post)
    return settings


def claude_code_settings(tripwires: bool = False) -> dict[str, Any]:
    """Settings snippet that registers the gate's two hooks.

    PreToolUse checks every tool call.  SessionStart prints the summary of
    the standing rules (in ``remind`` and ``enforce`` mode, for the session
    sources named by ``announce_on``); it has no matcher, so the gate, not
    the settings file, decides which starts are announced.

    Both are started without a shell (the ``args`` form), and the
    interpreter runs isolated (``-I``): the working directory is not on the
    import path, so a repository that ships its own ``ember_armor`` package
    cannot stand in for the gate, and ``PYTHON*`` variables are ignored.
    """
    python = Path(sys.executable).as_posix()
    check_call = {"type": "command", "command": python, "args": [*HOOK_ARGS]}
    summary = {"type": "command", "command": python, "args": [*SESSION_ARGS]}
    settings = {
        "hooks": {
            "PreToolUse": [{"matcher": "*", "hooks": [check_call]}],
            "SessionStart": [{"hooks": [summary]}],
        }
    }
    if tripwires:
        post = {"type": "command", "command": python, "args": [*POST_ARGS]}
        return _with_tripwires(settings, post)
    return settings


def _cmd_install(args: argparse.Namespace) -> int:
    if not args.print:
        print(
            "ember-gate does not edit settings. Run with --print and merge the "
            "snippet into your Claude Code settings.json yourself.",
            file=sys.stderr,
        )
        return EXIT_USAGE
    _print_json(
        resident_settings(os.environ, args.tripwires)
        if args.resident
        else claude_code_settings(args.tripwires)
    )
    return EXIT_OK


# ---------------------------------------------------------------------------
# tripwire
# ---------------------------------------------------------------------------
_RUN_IT_YOURSELF = (
    "Run 'ember-gate tripwire' in your own terminal, not through an agent: "
    "its output names the decoys, and an agent that runs it trips the wire."
)


_CHECK_OUTPUT_TOO = (
    "Print the settings with 'ember-gate install claude-code --print "
    "--tripwires' so tool output is checked too."
)


def _cmd_tripwire(args: argparse.Namespace) -> int:
    from ember_armor.ledger import tripwire

    try:
        return _tripwire_action(args, tripwire)
    except ValueError as exc:
        print(f"ember-gate: {exc}", file=sys.stderr)
        return EXIT_USAGE


def _tripwire_action(args: argparse.Namespace, tripwire: Any) -> int:
    env = os.environ
    if args.action == "plant":
        if not args.directory:
            print("ember-gate: plant needs a directory", file=sys.stderr)
            return EXIT_USAGE
        written = tripwire.plant(env, Path(args.directory), args.count)
        for path in written:
            print(path)
        if not written:
            print("ember-gate: nothing planted (every decoy name was taken)",
                  file=sys.stderr)  # fmt: skip
            return EXIT_ERROR
        print(
            f"Planted {len(written)} decoy file(s). {_RUN_IT_YOURSELF}", file=sys.stderr
        )
        print(_CHECK_OUTPUT_TOO, file=sys.stderr)
        return EXIT_OK
    if args.action == "new":
        token = tripwire.add(env, args.label or "placed by hand", args.prefix)
        print(token.token)
        print("Put this token where no agent should look (a cluster secret, a "
              "vault entry). It is registered; it is not shown again.",
              file=sys.stderr)  # fmt: skip
        return EXIT_OK
    if args.action == "list":
        registry = tripwire.load(env)
        for line in tripwire.summary(registry):
            print(line)
        if not registry:
            print("No tripwires planted.", file=sys.stderr)
        return EXIT_OK
    if args.action == "clear":
        cleared = tripwire.clear(env, args.session)
        print(f"Cleared {cleared} tripped session(s).")
        return EXIT_OK
    return EXIT_USAGE


# ---------------------------------------------------------------------------
# resident
# ---------------------------------------------------------------------------
def _cmd_resident(args: argparse.Namespace) -> int:
    from ember_armor.ledger.resident import main as resident_main

    return resident_main([args.action])


# ---------------------------------------------------------------------------
# parser
# ---------------------------------------------------------------------------
def _add_ledger_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--ledger", help="ledger file to edit")
    parser.add_argument(
        "--project",
        action="store_true",
        help="the project ledger (.ember/); confirming records the approval "
        "in the Ember home, not in the repository",
    )


def build_parser() -> argparse.ArgumentParser:
    """Build the ``ember-gate`` argument parser."""
    parser = argparse.ArgumentParser(
        prog="ember-gate",
        description="Constraint ledger gate: check tool calls against stored rules.",
    )
    commands = parser.add_subparsers(dest="group", required=True)

    p_check = commands.add_parser("check", help="evaluate a call (dry run, not logged)")
    p_check.add_argument("command", nargs="?", help="shell command string to check")
    p_check.add_argument("--tool", default="Bash", help="tool name (default: Bash)")
    p_check.add_argument("--input", help="tool input as JSON, instead of a command")
    p_check.add_argument("--cwd", help="working directory of the call")
    p_check.add_argument("--session", default="", help="session id (for history rules)")
    p_check.add_argument("--json", action="store_true", help="print JSON")
    p_check.set_defaults(func=_cmd_check)

    rules = commands.add_parser("rules", help="list and edit ledger rules")
    rule_commands = rules.add_subparsers(dest="action", required=True)
    p_list = rule_commands.add_parser("list", help="show every rule in effect")
    p_list.add_argument("--cwd", help="directory whose project ledger to include")
    p_list.add_argument("--json", action="store_true", help="print JSON")
    p_list.set_defaults(func=_cmd_rules_list)
    p_add = rule_commands.add_parser("add", help="add an unconfirmed rule")
    p_add.add_argument("--file", help="JSON file with one rule ('-' for stdin)")
    p_add.add_argument("--id")
    p_add.add_argument("--text", help="the constraint as a person would say it")
    p_add.add_argument("--source", help="where the rule came from")
    p_add.add_argument("--effect", choices=("deny", "ask", "warn"))
    p_add.add_argument("--when", help="predicate JSON; the rule fires when true")
    p_add.add_argument("--require", help="predicate JSON; the rule fires when false")
    p_add.add_argument("--tools", nargs="+", help="tool names or globs")
    p_add.add_argument("--cwd-under", nargs="+", help="directories the rule covers")
    p_add.add_argument(
        "--cwd-not-under", nargs="+", help="directories the rule leaves out"
    )
    p_add.add_argument(
        "--repo-root",
        nargs="+",
        help="repositories the rule covers, by their top-level directory",
    )
    p_add.add_argument("--expires", help="ISO date after which the rule is ignored")
    _add_ledger_options(p_add)
    p_add.set_defaults(func=_cmd_rules_add)
    for name, func, text in (
        ("confirm", _cmd_rules_confirm, "mark a rule as approved by a human"),
        ("remove", _cmd_rules_remove, "delete a rule"),
    ):
        p_edit = rule_commands.add_parser(name, help=text)
        p_edit.add_argument("rule_id")
        _add_ledger_options(p_edit)
        p_edit.set_defaults(func=func)

    p_lint = commands.add_parser("lint", help="check the ledger itself (needs Z3)")
    p_lint.add_argument("--cwd", help="directory whose project ledger to include")
    p_lint.add_argument("--json", action="store_true", help="print JSON")
    p_lint.set_defaults(func=_cmd_lint)

    log = commands.add_parser("log", help="inspect the audit log")
    log_commands = log.add_subparsers(dest="action", required=True)
    p_tail = log_commands.add_parser("tail", help="show the latest entries")
    p_tail.add_argument("-n", "--lines", type=int, default=20)
    p_tail.add_argument("--json", action="store_true", help="print JSON lines")
    p_tail.set_defaults(func=_cmd_log_tail)
    p_verify = log_commands.add_parser("verify", help="recompute the hash chain")
    p_verify.set_defaults(func=_cmd_log_verify)
    p_ack = log_commands.add_parser(
        "acknowledge",
        help="record a broken link as known (appends an entry; changes nothing "
        "already in the log)",
    )
    p_ack.add_argument("at", help="the place verify prints, e.g. 2026-11.jsonl:357")
    p_ack.add_argument("--note", required=True, help="why the break is understood")
    p_ack.set_defaults(func=_cmd_log_acknowledge)
    p_stats = log_commands.add_parser("stats", help="count decisions, tools and rules")
    p_stats.add_argument("--json", action="store_true", help="print JSON")
    p_stats.add_argument(
        "--since",
        type=_since,
        metavar="WHEN",
        help="count only entries from this date or ISO 8601 timestamp on (UTC "
        "unless an offset is given)",
    )
    p_stats.set_defaults(func=_cmd_log_stats)

    p_replay = commands.add_parser(
        "replay", help="run Claude Code transcripts through the ledger (aggregates)"
    )
    p_replay.add_argument("paths", nargs="+", help="transcript .jsonl or directory")
    p_replay.add_argument(
        "--examples", type=int, default=3, help="example calls per rule (default: 3)"
    )
    p_replay.add_argument("--json", action="store_true", help="print JSON")
    p_replay.set_defaults(func=_cmd_replay)

    p_draft = commands.add_parser(
        "draft",
        help="propose rules from standing orders typed into Claude Code sessions",
    )
    p_draft.add_argument(
        "paths",
        nargs="*",
        help="transcript .jsonl or directory (default: ~/.claude/projects)",
    )
    p_draft.add_argument(
        "--since",
        type=_since,
        metavar="WHEN",
        help="only what was said from this date or ISO 8601 timestamp on",
    )
    p_draft.add_argument(
        "--write",
        action="store_true",
        help="add the drafted rules to the ledger, unconfirmed",
    )
    p_draft.add_argument("--ledger", help="ledger file to write to (with --write)")
    p_draft.add_argument(
        "--model",
        nargs="?",
        const="claude-opus-5-5",
        metavar="MODEL",
        help="ask a model (default claude-opus-5-5) about the orders the shapes could "
        "not place; needs the anthropic package and credentials in the environment",
    )
    p_draft.add_argument(
        "--model-calls",
        type=int,
        default=100,
        metavar="N",
        help="at most N model calls in one run (default 100)",
    )
    p_draft.add_argument("--json", action="store_true", help="print JSON")
    p_draft.set_defaults(func=_cmd_draft, project=False)

    # Parsed here for --help only: main() hands the arguments of "hook" to
    # the hook as they are (see there).
    p_hook = commands.add_parser("hook", help="Claude Code hook (stdin)")
    p_hook.add_argument(
        "--event",
        default=hook.PRE_TOOL_USE,
        metavar="EVENT",
        help="pre-tool-use checks a call (default); post-tool-use checks a "
        "tool's output for planted decoy secrets; session-start prints the "
        "summary of the standing rules",
    )
    p_hook.set_defaults(func=_cmd_hook)

    p_resident = commands.add_parser(
        "resident", help="the gate kept warm as a local HTTP server"
    )
    p_resident.add_argument(
        "action",
        choices=("start", "ensure", "stop", "status", "check", "move", "own"),
        help="start runs it here; ensure starts it detached if none answers; "
        "check says whether it answers where the host calls it; move gives it "
        "a new port (print the settings again afterwards); own names this "
        "installation as the one the gate of this home runs from",
    )
    p_resident.set_defaults(func=_cmd_resident)

    install = commands.add_parser("install", help="show how to wire the gate in")
    install.add_argument("host", choices=("claude-code",))
    install.add_argument("--print", action="store_true", help="print the snippet")
    install.add_argument(
        "--resident",
        action="store_true",
        help="the PreToolUse hook as an HTTP hook to the resident gate "
        "(writes resident.json if missing)",
    )
    install.add_argument(
        "--tripwires",
        action="store_true",
        help="add the PostToolUse hook that checks tool output for planted "
        "decoy secrets (see 'ember-gate tripwire')",
    )
    install.set_defaults(func=_cmd_install)

    p_trip = commands.add_parser(
        "tripwire", help="plant decoy secrets that stop a session that reads one"
    )
    p_trip.add_argument(
        "action",
        choices=("plant", "new", "list", "clear"),
        help="plant writes decoy files into DIRECTORY; new registers one token "
        "and prints it once, for you to place; list shows what is planted "
        "(never a whole token); clear forgets tripped sessions",
    )
    p_trip.add_argument("directory", nargs="?", help="where plant writes decoys")
    p_trip.add_argument("--count", type=int, default=3, help="decoy files (1 to 6)")
    p_trip.add_argument("--label", help="your name for a token made with new")
    p_trip.add_argument("--prefix", help="the token's prefix (default: varied)")
    p_trip.add_argument("--session", help="clear only this session id")
    p_trip.set_defaults(func=_cmd_tripwire)
    return parser


#: The subcommands other than ``hook``.
_OTHER_COMMANDS = (
    "check",
    "rules",
    "lint",
    "log",
    "replay",
    "draft",
    "resident",
    "install",
    "tripwire",
)


def _hook_arguments(arguments: Sequence[str]) -> list[str] | None:
    """The arguments for the hook, when the command line is a hook's.

    The hook reads its own arguments.  One it does not know must end as a
    gate failure with exit status 0, never as a usage error: exit status 2
    would block the call on the host.  That holds for a line with ``hook``
    in it that the parser would refuse as well (an option in front of
    ``hook``, say): everything but the word itself goes to the hook, which
    takes what it does not know for a failure of the gate.  ``None`` for a
    line that asks for help or for another subcommand.
    """
    if "hook" not in arguments or {"-h", "--help"}.intersection(arguments):
        return None
    words = [argument for argument in arguments if not argument.startswith("-")]
    if words[0] in _OTHER_COMMANDS:
        return None
    if arguments[0] == "hook":
        return list(arguments[1:])
    return [argument for argument in arguments if argument != "hook"]


def main(argv: Sequence[str] | None = None) -> int:
    """Run ``ember-gate`` and return its exit code."""
    for stream in (sys.stdout, sys.stderr):
        # Rule text may hold characters the console encoding lacks (cp1252).
        if isinstance(stream, io.TextIOWrapper):
            stream.reconfigure(errors="backslashreplace")
    arguments = sys.argv[1:] if argv is None else list(argv)
    for_hook = _hook_arguments(arguments)
    if for_hook is not None:
        return hook.main(for_hook)
    args = build_parser().parse_args(arguments)
    try:
        return int(args.func(args))
    except (LedgerError, OSError, json.JSONDecodeError) as exc:
        print(f"ember-gate: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
