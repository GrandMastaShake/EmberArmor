"""Evaluate ledger rules against the facts of one tool call.

Evaluation is direct: each predicate is computed on the extracted facts.
No solver is involved and no model is called.  When several rules fire the
most restrictive effect wins (``deny`` over ``ask`` over ``warn``).
"""

from __future__ import annotations

import json
import math
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from fnmatch import fnmatchcase
from functools import lru_cache

from ember_armor.ledger.facts import Facts
from ember_armor.ledger.model import (
    SEVERITY,
    AllPred,
    AnyPred,
    ArgPred,
    AssignsPred,
    CommandPred,
    CountExceedsPred,
    Decision,
    DynamicShellPred,
    ExprPred,
    FiredRule,
    NotPrecededByPred,
    NotPred,
    PathPred,
    Predicate,
    Rule,
    TextRegexPred,
    UnknownDirectoryPred,
    exceptable,
)
from ember_armor.ledger.paths import (
    UNKNOWN_DIR,
    PathFact,
    is_under,
    matches_glob,
    may_match,
    normalize,
    resolve_pattern,
    tree_reaches,
)
from ember_armor.ledger.shell import SimpleCommand, program_name
from ember_armor.ledger.shell.argv import has_flag, operand_positions, operands

TYPE_CHECKING = False
if TYPE_CHECKING:
    from fractions import Fraction
    from typing import Any, Protocol

    from ember_armor.ledger.exceptions import ExceptedRule, RuleException

TEXT_LIMIT = 20_000
_MISSING = object()
#: ``finder(directory)``: root of the nearest enclosing git repository of a
#: normalised directory, or ``None``; see :mod:`ember_armor.ledger.repo`.
RepoFinder = Callable[[str], str | None]
#: What a relative directory of an exception resolves against: nowhere.
_NO_BASE = "/\x00"
_ERROR_CHARS = 300

#: Options that take a value and may stand before a program's subcommand.
_GLOBAL_VALUE_FLAGS: dict[str, frozenset[str]] = {
    "git": frozenset({"-C", "-c", "--git-dir", "--work-tree", "--namespace",
                      "--super-prefix", "--config-env", "--attr-source"}),
    "docker": frozenset({"--context", "-c", "--config", "-H", "--host", "-l",
                         "--log-level", "-f", "--file", "-p", "--project-name",
                         "--profile", "--env-file", "--project-directory"}),
    "kubectl": frozenset({"-n", "--namespace", "--context", "--kubeconfig",
                          "--cluster", "--user", "-s", "--server", "--as"}),
    "aws": frozenset({"--profile", "--region", "--endpoint-url", "--output"}),
    "gh": frozenset({"-R", "--repo"}),
    "npm": frozenset({"--prefix", "-w", "--workspace"}),
    "vercel": frozenset({"-t", "--token", "-S", "--scope", "--cwd", "-A",
                         "--local-config", "-Q", "--global-config"}),
}  # fmt: skip
_GLOBAL_VALUE_FLAGS["podman"] = _GLOBAL_VALUE_FLAGS["docker"]
_GLOBAL_VALUE_FLAGS["docker-compose"] = _GLOBAL_VALUE_FLAGS["docker"]
_GLOBAL_VALUE_FLAGS["podman-compose"] = _GLOBAL_VALUE_FLAGS["docker"]
_GLOBAL_VALUE_FLAGS["ctr"] = frozenset({"-n", "--namespace", "-a", "--address",
                                        "--timeout", "--connect-timeout"})  # fmt: skip
_GLOBAL_VALUE_FLAGS["gsutil"] = frozenset({"-o", "-h", "-u", "-i"})
_GLOBAL_VALUE_FLAGS["helm"] = frozenset({"-n", "--namespace", "--kube-context",
                                         "--kubeconfig"})  # fmt: skip
#: Windows tools that read their own subcommands and arguments in any letter
#: case, whichever shell starts them (``REG DELETE``, ``NETSH ADVFIREWALL``).
_CASELESS_PROGRAMS = frozenset(
    {"reg", "netsh", "sc", "net", "certutil", "bcdedit", "diskpart", "format",
     "schtasks", "wmic", "robocopy", "icacls", "takeown", "vssadmin", "wevtutil",
     "fsutil", "cipher", "setx", "manage-bde"}
)  # fmt: skip
_GLOBAL_VALUE_FLAGS["oc"] = _GLOBAL_VALUE_FLAGS["kubectl"]
_GLOBAL_VALUE_FLAGS["vc"] = _GLOBAL_VALUE_FLAGS["vercel"]
_GLOBAL_VALUE_FLAGS["pnpm"] = frozenset({"-C", "--dir", "-F", "--filter"})
#: Claude Code's flags that always take a value (not ``--debug`` or
#: ``--resume``, whose value is optional): ``claude --model x plugin install``.
_GLOBAL_VALUE_FLAGS["claude"] = frozenset(
    {"--model", "--fallback-model", "--settings", "--setting-sources",
     "--mcp-config", "--permission-mode", "--permission-prompt-tool",
     "--system-prompt", "--append-system-prompt", "--add-dir",
     "--output-format", "--input-format", "--max-turns", "--session-id",
     "--agent", "--agents", "--plugin-dir", "--allowedTools",
     "--allowed-tools", "--disallowedTools", "--disallowed-tools", "--betas"}
)  # fmt: skip
_GLOBAL_VALUE_FLAGS["claude-code"] = _GLOBAL_VALUE_FLAGS["claude"]


@dataclass(frozen=True)
class PastCall:
    """An earlier call of the session: when it was proposed, and its facts."""

    time: float
    facts: Facts


if TYPE_CHECKING:

    class History(Protocol):
        """Source of earlier calls for the history predicates."""

        def earlier(self, session: str) -> Iterable[PastCall]:
            """Earlier calls of *session* that were proposed and not denied."""
            ...

else:

    class History:
        """Source of earlier calls for the history predicates.

        Any object with ``earlier(session)`` serves; the audit log and
        :class:`MemoryHistory` do.  (A protocol while type checking.)
        """


class MemoryHistory:
    """In-memory :class:`History`, for tests and for replaying transcripts."""

    def __init__(self, calls: Iterable[PastCall] = ()) -> None:
        self.calls = list(calls)

    def add(self, facts: Facts, when: float) -> None:
        """Record a call as having been proposed at *when* (epoch seconds)."""
        self.calls.append(PastCall(when, facts))

    def earlier(self, session: str) -> Iterable[PastCall]:
        """Recorded calls of *session*, oldest first."""
        return [call for call in self.calls if call.facts.session == session]


@dataclass(eq=False, repr=False)
class _Session:
    """The earlier calls of one session, read from the history at most once."""

    history: History
    calls: list[PastCall] | None = None

    def earlier(self, session: str) -> list[PastCall]:
        if self.calls is None:
            self.calls = list(self.history.earlier(session))
        return self.calls


class _Roots:
    """Nearest enclosing repositories, looked up at most once per directory.

    Nothing is looked up, and the lookup module is not even loaded, until a
    rule or an exception with ``repo_root`` has to be judged.  A lookup that
    fails is recorded and answered as unknown.  (A plain class, like
    ``_Area``: every call loads this module, and a dataclass is slow to
    define.)
    """

    __slots__ = ("created", "errors", "find", "found", "windows")

    def __init__(
        self,
        find: RepoFinder | None,
        windows: bool,
        created: tuple[str, ...] = (),
    ) -> None:
        self.find = find
        self.windows = windows
        self.found: dict[str, str | None] = {}
        self.errors: list[str] = []
        # Repositories the command string itself creates (``git clone``,
        # ``git worktree add``, ``git init``): roots the filesystem does not
        # hold yet when the call is judged, deepest first.
        self.created = tuple(sorted(created, key=len, reverse=True))

    def root(self, directory: str) -> str | None:
        """Repository root of *directory*; ``UNKNOWN_DIR`` when not known."""
        if directory == UNKNOWN_DIR or "$" in directory:
            return UNKNOWN_DIR
        for made in self.created:
            if directory == made or is_under(directory, made, windows=self.windows):
                return made
        if directory not in self.found:
            if self.find is None:
                from ember_armor.ledger.repo import finder

                self.find = finder(self.windows)
            try:
                self.found[directory] = self.find(directory)
            except Exception as exc:
                # Whatever a lookup raises, the other rules are still judged.
                reason = str(exc) or type(exc).__name__
                problem = f"repository lookup failed for {directory}: {reason}"
                self.errors.append(problem[:_ERROR_CHARS])
                self.found[directory] = UNKNOWN_DIR
        return self.found[directory]


class _Area:
    """Resolved directory scope of a rule or of an exception.

    ``lenient`` is how a directory that cannot be known is judged: inside
    for the scope of a rule (a ``cd`` the gate cannot read must not lead out
    of it), outside for an exception (and must not lead into one).
    """

    __slots__ = ("lenient", "not_under", "roots", "under")

    def __init__(
        self,
        under: tuple[str, ...],
        not_under: tuple[str, ...],
        roots: tuple[str, ...],
        lenient: bool,
    ) -> None:
        self.under = under
        self.not_under = not_under
        self.roots = roots
        self.lenient = lenient


@dataclass(frozen=True, eq=False, repr=False)
class _Context:
    """What a predicate is evaluated with.

    ``base`` is the directory relative path patterns resolve against
    (``None``: the working directory of the call) and ``area`` the directory
    scope of the rule, which its history predicates apply to earlier calls.
    """

    base: str | None
    past: _Session | None
    now: float
    roots: _Roots
    area: _Area | None = None
    possible: tuple[str, ...] = ()
    #: True where the predicate holding makes the rule fire (it is not under
    #: a ``not``, in a ``require``, or an exception's ``when``).  A path may
    #: then be matched with its 8.3 short names (``CLAUDE~1``): Windows opens
    #: the same file by either name, and which long name a short one stands
    #: for is known only on the disk.  Where holding spares the call, short
    #: names count for the exceptions inside a path predicate instead.  Either
    #: way a short name can only make the gate stricter.
    fires: bool = True


# ---------------------------------------------------------------------------
# Leaf predicates
# ---------------------------------------------------------------------------
@lru_cache(maxsize=4096)
def _program_set(programs: tuple[str, ...], fold: bool) -> frozenset[str]:
    """A rule's program names as the matcher compares them, built once.

    *fold* lower-cases them, as on Windows or in a case-blind shell.
    """
    return frozenset(p.lower() if fold else p for p in programs)


def _command_matches(command: SimpleCommand, pred: CommandPred, windows: bool) -> bool:
    if pred.shell != "any" and command.shell != pred.shell:
        return False
    caseless = program_name(command.argv[0]) in _CASELESS_PROGRAMS
    fold = command.shell != "bash" or caseless

    def norm(text: str) -> str:
        return text.lower() if fold else text

    # Windows finds ``GIT`` and ``Git.exe`` as well, whichever shell asks.
    name = program_name(command.argv[0], fold=fold or windows)
    if pred.program and name not in _program_set(pred.program, windows or fold):
        return False
    rest = command.argv[1:]
    if pred.subcommand:
        value_flags = _GLOBAL_VALUE_FLAGS.get(name.lower(), frozenset())
        positions = operand_positions(
            command, value_flags, slash_flags=command.shell == "cmd"
        )[: len(pred.subcommand)]
        wanted = [norm(part) for part in pred.subcommand]
        if [norm(command.argv[i]) for i in positions] != wanted:
            return False
        # What follows the subcommand: ``git -C . checkout`` has no ``.``.
        rest = command.argv[positions[-1] + 1 :]
    if pred.flags_any and not any(has_flag(command, f) for f in pred.flags_any):
        return False
    if not all(has_flag(command, flag) for flag in pred.flags_all):
        return False
    if any(has_flag(command, flag) for flag in pred.flags_none):
        return False
    args = [norm(arg) for arg in rest]

    def listed(globs: Iterable[str]) -> bool:
        return any(fnmatchcase(arg, norm(glob)) for arg in args for glob in globs)

    if pred.args_any_glob and not listed(pred.args_any_glob):
        return False
    if listed(pred.args_none_glob):
        return False
    if pred.regex is not None:
        texts = (" ".join(rest), command.stdin, " ".join(command.upstream))
        return any(pred.regex.search(text[:TEXT_LIMIT]) for text in texts)
    return True


def _resolve(
    pattern: str, base: str | None, facts: Facts, *, bare: bool = False
) -> str:
    return resolve_pattern(
        pattern,
        base or facts.cwd,
        windows=facts.windows,
        home=facts.home,
        variables=facts.variables,
        bare_anywhere=bare,
    )


def _anywhere(pattern: str) -> bool:
    """True for a resolved pattern that does not depend on a location."""
    return pattern.startswith("**/")


def _under_any(
    path: str, directories: Iterable[str], windows: bool, short_names: bool = False
) -> bool:
    """True when *path* is inside one of the resolved *directories*."""
    return any(
        is_under(path, directory, windows=windows, short_names=short_names)
        for directory in directories
    )


def _beyond(path: str, cwd: str, windows: bool) -> tuple[list[str], int]:
    """The segments of *path* and how many of them it shares with *cwd*.

    An exception judged from where the call is made never looks at the
    shared part: a directory there is the working directory or above it.
    """
    parts, base = path.split("/"), cwd.split("/")
    if windows:
        base = [segment.lower() for segment in base]
    shared = 0
    for mine, theirs in zip(parts, base, strict=False):
        if (mine.lower() if windows else mine) != theirs:
            break
        shared += 1
    return parts, shared


def _within(
    path: str,
    cwd: str,
    directories: list[str],
    windows: bool,
    short_names: bool = False,
) -> bool:
    """True when *path* is, or is inside, one of *directories* seen from *cwd*.

    A directory counts only when it is not the working directory and not
    above it: the part of the path it shares with *cwd* is never looked at.
    ``**/build`` therefore covers ``./build/x`` and ``../build``, and neither
    a project that lies below some directory named ``build`` nor that
    directory itself.
    """
    if not directories:
        return False
    parts, shared = _beyond(path, cwd, windows)
    for end in range(shared + 1, len(parts) + 1):
        candidate = "/".join(parts[:end])
        if any(
            matches_glob(candidate, d, windows=windows, short_names=short_names)
            for d in directories
        ):
            return True
    return False


def _spared_beside(
    path: PathFact,
    facts: Facts,
    pairs: tuple[tuple[str, tuple[str, ...]], ...],
    windows: bool,
) -> bool:
    """True when *path* lies in a directory *pairs* names, next to a sibling
    the call touches the same way.

    Judged like ``not_within``: the directory must not be the working
    directory or above it.  ``{"bin": ["obj"]}`` spares ``./bin`` and
    ``./bin/Debug`` when the call also deletes ``./obj``.
    """

    def fold(text: str) -> str:
        return text.lower() if windows else text

    others = {
        fold(other.path.rstrip("/"))
        for other in facts.paths
        if other.op == path.op and other.path != path.path
    }
    if not others:
        return False
    table = {fold(name): [fold(s) for s in siblings] for name, siblings in pairs}
    parts, shared = _beyond(path.path, facts.cwd, windows)
    for end in range(shared + 1, len(parts) + 1):
        siblings = table.get(fold(parts[end - 1]))
        if siblings:
            parent = "/".join(parts[: end - 1])
            if any(fold(f"{parent}/{sibling}") in others for sibling in siblings):
                return True
    return False


def _path_holds(
    pred: PathPred, base: str | None, facts: Facts, fires: bool = True
) -> bool:
    """True when one path of the call satisfies every field of *pred*.

    *fires* is :attr:`_Context.fires`: the fields that name what is matched
    (``under``, ``glob``) then take 8.3 short names, otherwise the fields that
    name what is spared (``not_under``, ``not_within``, ``not_glob``) do.
    """
    if not facts.paths:
        return False
    windows = facts.windows
    spare = not fires and windows
    under = [_resolve(d, base, facts) for d in pred.under]
    not_under = [_resolve(d, base, facts) for d in pred.not_under]
    not_within = [_resolve(d, base, facts) for d in pred.not_within]
    globs = [_resolve(g, base, facts, bare=True) for g in pred.glob]
    not_globs = [_resolve(g, base, facts, bare=True) for g in pred.not_glob]

    def matches(path: PathFact) -> bool:
        if pred.op != "any" and path.op != pred.op:
            return False
        if pred.recursive is not None and path.recursive != pred.recursive:
            return False
        if under and not _under_any(path.path, under, windows, fires):
            return False
        # Where a path with an unresolved variable lies is not known, so only
        # an exception that holds anywhere (``**/name``) can apply to it.
        located = "$" not in path.path
        if _under_any(
            path.path, (d for d in not_under if located or _anywhere(d)), windows, spare
        ):
            return False
        local = [d for d in not_within if located or _anywhere(d)]
        if _within(path.path, facts.cwd, local, windows, spare):
            return False
        if pred.spared_beside and _spared_beside(
            path, facts, pred.spared_beside, windows
        ):
            return False
        if any(
            matches_glob(path.path, glob, windows=windows, short_names=spare)
            for glob in not_globs
            if located or _anywhere(glob)
        ):
            return False
        # An operand the shell still has to expand may name a matching file.
        if not globs or any(
            may_match(path.path, glob, windows=windows, short_names=fires)
            for glob in globs
        ):
            return True
        # A folder filled with unknown files (an unpacked archive, a clone)
        # may hold a matching file.
        return (
            path.op == "write"
            and path.recursive
            and any(
                tree_reaches(path.path, glob, windows=windows, short_names=fires)
                for glob in globs
            )
        )

    return any(matches(path) for path in facts.paths)


def _lookup(args: Any, dotted: str) -> Any:
    """Value at a dotted path in a structured tool input, or ``_MISSING``."""
    value = args
    for part in dotted.split("."):
        if isinstance(value, Mapping) and part in value:
            value = value[part]
        elif isinstance(value, list) and part.isdigit() and int(part) < len(value):
            value = value[int(part)]
        else:
            return _MISSING
    return value


def _number(value: Any) -> Fraction | float | None:
    """Exact value of a numeric argument (a float only when not finite).

    Comparisons and sums are exact, so they agree with what lint proves
    about the same rules.
    """
    from fractions import Fraction

    if isinstance(value, bool):
        return None
    if isinstance(value, str):
        try:
            value = float(value)
        except ValueError:
            return None
    if isinstance(value, int) or (isinstance(value, float) and math.isfinite(value)):
        return Fraction(value)
    return value if isinstance(value, float) else None


def _ordered(left: Fraction | float, op: str, right: Fraction | float) -> bool:
    return {
        "<": left < right,
        "<=": left <= right,
        ">": left > right,
        ">=": left >= right,
        "==": left == right,
        "!=": left != right,
    }[op]


def _arg_holds(pred: ArgPred, facts: Facts) -> bool:
    value = _lookup(facts.args, pred.name)
    if value is _MISSING:
        return False
    if pred.op == "matches":
        text = value[:TEXT_LIMIT] if isinstance(value, str) else None
        return text is not None and pred.value.search(text) is not None
    if pred.op == "in":
        return value in pred.value
    left, right = _number(value), _number(pred.value)
    if left is not None and right is not None and not isinstance(pred.value, str):
        return _ordered(left, pred.op, right)
    if pred.op == "==":
        return bool(value == pred.value)
    if pred.op == "!=":
        return bool(value != pred.value)
    return False


def _expr_holds(pred: ExprPred, facts: Facts) -> bool:
    from fractions import Fraction

    total: Fraction | float = Fraction(0)
    for name, coefficient in pred.lhs:
        number = _number(_lookup(facts.args, name))
        if number is None:
            return False
        total += Fraction(coefficient) * number
    return _ordered(total, pred.op, Fraction(pred.rhs))


def _assigns(pred: AssignsPred, facts: Facts) -> bool:
    """True when the call sets a variable named by *pred* (Windows folds case)."""
    if facts.windows:
        names = [name.upper() for name in facts.assigned]
        return any(fnmatchcase(n, glob.upper()) for n in names for glob in pred.name)
    return any(fnmatchcase(n, glob) for n in facts.assigned for glob in pred.name)


#: How many string values ``"field": "*"`` looks at in one tool input.
MAX_TEXT_VALUES = 512


def _strings(value: Any, found: list[str], depth: int = 0) -> None:
    """Every string in *value*, nested in objects and lists (keys included)."""
    if len(found) >= MAX_TEXT_VALUES or depth > 32:
        return
    if isinstance(value, str):
        found.append(value)
    elif isinstance(value, Mapping):
        for key, inner in value.items():
            _strings(key, found, depth + 1)
            _strings(inner, found, depth + 1)
    elif isinstance(value, list | tuple):
        for inner in value:
            _strings(inner, found, depth + 1)


def _text_holds(pred: TextRegexPred, facts: Facts) -> bool:
    if pred.field == "*":
        texts: list[str] = []
        _strings(facts.args, texts)
        return any(pred.regex.search(text[:TEXT_LIMIT]) for text in texts)
    value = _lookup(facts.args, pred.field)
    if value is _MISSING:
        return False
    text = value if isinstance(value, str) else json.dumps(value, default=str)
    return pred.regex.search(text[:TEXT_LIMIT]) is not None


# ---------------------------------------------------------------------------
# Predicate tree
# ---------------------------------------------------------------------------
def _reads_history(pred: Predicate) -> bool:
    """True when evaluating *pred* may need the session's earlier calls."""
    if isinstance(pred, NotPrecededByPred | CountExceedsPred):
        return True
    if isinstance(pred, AllPred | AnyPred):
        return any(_reads_history(inner) for inner in pred.of)
    return isinstance(pred, NotPred) and _reads_history(pred.of)


def _cheapest_first(parts: tuple[Predicate, ...]) -> list[Predicate]:
    """Order the parts so the history is read only when nothing else decides."""
    return sorted(parts, key=_reads_history)


def _past_matches(pred: Predicate, facts: Facts, ctx: _Context) -> list[PastCall]:
    """Earlier calls of the session on which *pred* holds.

    A call without a session id has no history: unrelated calls must not
    vouch for each other.  A rule with a directory scope sees of an earlier
    call what it would see of this one: the commands that ran in scope.
    """
    if ctx.past is None or not facts.session:
        return []
    inner = replace(ctx, past=None)

    def seen(past: Facts) -> Facts | None:
        # Judge the earlier call with the path flavour and home of this one.
        now = replace(
            past, windows=facts.windows, home=facts.home, variables=facts.variables
        )
        return _view(now, ctx.area, ctx.roots)[0]

    return [
        past
        for past in ctx.past.earlier(facts.session)
        if (view := seen(past.facts)) is not None and _holds(pred, view, inner)
    ]


def _holds(pred: Predicate, facts: Facts, ctx: _Context) -> bool:
    """Truth value of one predicate on the facts of a call."""
    if isinstance(pred, CommandPred):
        return any(
            _command_matches(command, pred, facts.windows)
            for command in facts.commands
            if command.argv
        )
    if isinstance(pred, PathPred):
        return _path_holds(pred, ctx.base, facts, ctx.fires)
    if isinstance(pred, ArgPred):
        return _arg_holds(pred, facts)
    if isinstance(pred, ExprPred):
        return _expr_holds(pred, facts)
    if isinstance(pred, TextRegexPred):
        return _text_holds(pred, facts)
    if isinstance(pred, DynamicShellPred):
        if not pred.reason:
            return bool(facts.dynamic)
        return any(reason.kind in pred.reason for reason in facts.dynamic)
    if isinstance(pred, AssignsPred):
        return _assigns(pred, facts)
    if isinstance(pred, UnknownDirectoryPred):
        return bool(ctx.possible)
    if isinstance(pred, AllPred):
        return all(_holds(inner, facts, ctx) for inner in _cheapest_first(pred.of))
    if isinstance(pred, AnyPred):
        return any(_holds(inner, facts, ctx) for inner in _cheapest_first(pred.of))
    if isinstance(pred, NotPred):
        return not _holds(pred.of, facts, replace(ctx, fires=not ctx.fires))
    if isinstance(pred, NotPrecededByPred):
        return not _past_matches(
            pred.predicate, facts, replace(ctx, fires=not ctx.fires)
        )
    if isinstance(pred, CountExceedsPred):
        matches = _past_matches(pred.predicate, facts, ctx)
        if pred.within_seconds is not None:
            oldest = ctx.now - pred.within_seconds
            matches = [past for past in matches if past.time >= oldest]
        return len(matches) > pred.max
    raise TypeError(f"unknown predicate {type(pred).__name__}")


# ---------------------------------------------------------------------------
# Directory scopes
# ---------------------------------------------------------------------------
def _area(
    under: tuple[str, ...],
    not_under: tuple[str, ...],
    roots: tuple[str, ...],
    base: str | None,
    facts: Facts,
    *,
    lenient: bool,
) -> _Area | None:
    """The directory scope with its patterns resolved; ``None`` when empty."""
    if not (under or not_under or roots):
        return None

    def resolved(patterns: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(_resolve(pattern, base, facts) for pattern in patterns)

    return _Area(resolved(under), resolved(not_under), resolved(roots), lenient)


def _made_in(facts: Facts) -> str:
    """The working directory of the call, unknown when the host named none."""
    return facts.cwd if facts.located else UNKNOWN_DIR


def _placed(directory: str, area: _Area, facts: Facts) -> bool:
    """True when *directory* is under the area's directories and no exception."""
    if area.under and not _under_any(directory, area.under, facts.windows):
        return False
    return not _under_any(directory, area.not_under, facts.windows)


def _rooted(path: str, area: _Area, facts: Facts, roots: _Roots) -> bool | None:
    """Whether the nearest repository around *path* is one the area names.

    ``None`` when that cannot be known (the path is unknown, or the lookup
    failed) and the area is a rule's: the rule does not fire on it, and the
    built-in rule for unknown directories asks instead.  For an exception
    (``lenient`` false) the answer is then simply no.
    """
    root = roots.root(path)
    if root == UNKNOWN_DIR:
        return None if area.lenient else False
    return root is not None and any(
        matches_glob(root, wanted, windows=facts.windows) for wanted in area.roots
    )


def _inside(
    directory: str, where: str, area: _Area, facts: Facts, roots: _Roots
) -> bool | None:
    """Whether something done in *directory* is in *area*.

    *where* is what ``repo_root`` is asked about: the same directory for a
    command, the file for a file tool.  ``None`` means the directory is not
    known (see :func:`_rooted`).
    """
    if directory == UNKNOWN_DIR:
        return None if area.lenient else False
    if not _placed(directory, area, facts):
        return False
    return True if not area.roots else _rooted(where, area, facts, roots)


def _view(
    facts: Facts, area: _Area | None, roots: _Roots
) -> tuple[Facts | None, Facts | None]:
    """The part of a call that lies in *area*, and the part that might.

    The first is what the rule is judged on: of a shell call the commands
    that run in the area and the paths they touch; a call without commands
    as a whole, on its working directory and ``repo_root`` on each path it
    touches.  The second holds what runs in a directory the gate could not
    work out: the rule is not judged on it, but if it would have fired
    there, the call is reported as one a scoped rule might apply to.
    Either is ``None`` when it is empty.
    """
    if area is None:
        return facts, None
    if facts.commands:
        verdicts: dict[str, bool | None] = {}

        def inside(cwd: str) -> bool | None:
            if cwd not in verdicts:
                here = cwd or _made_in(facts)
                verdicts[cwd] = _inside(here, here, area, facts, roots)
            return verdicts[cwd]

        return _split(facts, inside)
    here = _made_in(facts)
    if here == UNKNOWN_DIR and (area.under or area.not_under):
        return None, facts
    if here != UNKNOWN_DIR and not _placed(here, area, facts):
        return None, None
    if not area.roots:
        return facts, None
    if not facts.paths:
        verdict = _rooted(here, area, facts, roots)
        if verdict:
            return facts, None
        return None, (facts if verdict is None else None)
    return _split_paths(facts, lambda p: _rooted(p.path, area, facts, roots))


def _split(
    facts: Facts, inside: Callable[[str], bool | None]
) -> tuple[Facts | None, Facts | None]:
    """A shell call divided by where its commands run: in, and maybe in."""
    sure = tuple(c for c in facts.commands if inside(c.cwd))
    unsure = tuple(c for c in facts.commands if inside(c.cwd) is None)
    sure_paths = tuple(p for p in facts.paths if inside(p.cwd))
    unsure_paths = tuple(p for p in facts.paths if inside(p.cwd) is None)
    view: Facts | None
    if len(sure) == len(facts.commands) and len(sure_paths) == len(facts.paths):
        view = facts
    elif sure or sure_paths:
        view = replace(facts, commands=sure, paths=sure_paths)
    else:
        view = None
    maybe = (
        replace(facts, commands=unsure, paths=unsure_paths)
        if unsure or unsure_paths
        else None
    )
    return view, maybe


def _split_paths(
    facts: Facts, rooted: Callable[[PathFact], bool | None]
) -> tuple[Facts | None, Facts | None]:
    """A call without commands divided by the repository of each path."""
    sure = tuple(p for p in facts.paths if rooted(p))
    unsure = tuple(p for p in facts.paths if rooted(p) is None)
    view: Facts | None
    if len(sure) == len(facts.paths):
        view = facts
    else:
        view = replace(facts, paths=sure) if sure else None
    return view, (replace(facts, paths=unsure) if unsure else None)


#: Options of ``git`` in front of the subcommand that take a value.
_GIT_GLOBAL_VALUES = frozenset(
    {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path",
     "--super-prefix", "--config-env", "--attr-source"}
)  # fmt: skip
#: Options of ``git worktree add`` that take a value.
_WORKTREE_ADD_VALUES = frozenset({"-b", "-B", "--orphan", "--reason"})


def _created_repositories(facts: Facts) -> tuple[str, ...]:
    """Directories the command string makes into repositories.

    ``git clone <url> [dir]``, ``git worktree add <path> [commit]`` and
    ``git init [dir]`` each give a repository root the filesystem does not
    hold when the call is judged, so a command that then runs there would
    be placed in the enclosing repository instead.  Each is resolved against
    the directory the command runs in; a command in an unknown directory,
    or a target the gate cannot resolve, gives nothing.
    """
    made: list[str] = []
    for command in facts.commands:
        if not command.argv or program_name(command.argv[0]) != "git":
            continue
        here = command.cwd or facts.cwd
        if here == UNKNOWN_DIR or command.cwd == UNKNOWN_DIR:
            continue
        words = operands(command, _GIT_GLOBAL_VALUES)
        if not words:
            continue
        target: str | None = None
        if words[0] == "init":
            target = words[1] if len(words) > 1 else "."
        elif words[0] == "clone" and len(words) > 1:
            if len(words) > 2:
                target = words[2]
            else:
                name = words[1].rstrip("/").rsplit("/", 1)[-1].rsplit(":", 1)[-1]
                target = name[:-4] if name.endswith(".git") else name
        elif words[:2] == ["worktree", "add"]:
            rest = operands(command, _GIT_GLOBAL_VALUES | _WORKTREE_ADD_VALUES)[2:]
            target = rest[0] if rest else None
        if not target or "$" in target or any(c in target for c in "*?["):
            continue
        resolved = normalize(
            target, here, windows=facts.windows, home=facts.home,
            variables=facts.variables,
        )  # fmt: skip
        if "$" not in resolved and resolved != UNKNOWN_DIR:
            made.append(resolved)
    return tuple(dict.fromkeys(made))


def _below(pattern: str, directory: str, windows: bool) -> bool:
    """True when the resolved *pattern* may name *directory* or a place below it.

    Segment by segment; a ``**`` may stand for any number of segments, so
    from there on the answer is yes.
    """
    wanted = pattern.rstrip("/").split("/")
    have = directory.rstrip("/").split("/")
    if windows:
        wanted, have = [w.lower() for w in wanted], [h.lower() for h in have]
    for index, segment in enumerate(have):
        if index == len(wanted):
            return False
        if "**" in wanted[index]:
            return True
        if not fnmatchcase(segment, wanted[index]):
            return False
    return True


def scope_reaches(
    rule: Rule, facts: Facts, repo_root: RepoFinder | None = None
) -> bool:
    """True when the scope of *rule* can hold in the directory of *facts* or below.

    This is asked when a session starts in that directory, before any call
    is made: could a command run there, or in a directory below it, be in
    the rule's scope?  ``tools`` is not looked at.  ``cwd_under`` can hold
    when the directory lies in one of its directories, or one of them lies
    below the directory.  ``cwd_not_under`` rules the rule out only when
    the directory itself lies in one of its directories.  ``repo_root`` can
    hold when one of the repositories may lie at or below the directory, or
    is the nearest one around it (looked up as in :func:`evaluate`).  A
    directory that is not known counts as in scope.
    """
    applies = rule.applies
    area = _area(
        applies.cwd_under,
        applies.cwd_not_under,
        applies.repo_root,
        rule.base,
        facts,
        lenient=True,
    )
    here = _made_in(facts)
    if area is None or here == UNKNOWN_DIR:
        return True
    windows = facts.windows
    if _under_any(here, area.not_under, windows):
        return False
    if area.under and not any(
        is_under(here, directory, windows=windows) or _below(directory, here, windows)
        for directory in area.under
    ):
        return False
    if not area.roots or any(_below(root, here, windows) for root in area.roots):
        return True
    verdict = _rooted(here, area, facts, _Roots(repo_root, windows))
    return verdict is None or verdict


# ---------------------------------------------------------------------------
# Owner exceptions
# ---------------------------------------------------------------------------
def _reads_paths(pred: Predicate) -> bool:
    """True when *pred* looks at the paths this call touches."""
    if isinstance(pred, PathPred):
        return True
    if isinstance(pred, AllPred | AnyPred):
        return any(_reads_paths(inner) for inner in pred.of)
    return isinstance(pred, NotPred) and _reads_paths(pred.of)


def _root_directory(directory: str) -> bool:
    """True for a resolved directory that is a whole filesystem or drive."""
    rest = directory[2:] if directory[1:2] == ":" else directory
    return not rest.strip("/*?")


def _beside(path: PathFact, zone: _Area, facts: Facts, roots: _Roots) -> bool:
    """True when *path* does not lie in the place an exception names.

    A path with an unresolved variable lies nowhere the gate knows.
    """
    if "$" in path.path:
        return True
    if zone.under and not _under_any(path.path, zone.under, facts.windows):
        return True
    return bool(zone.roots) and not _rooted(path.path, zone, facts, roots)


def _excepted(
    rule: Rule,
    facts: Facts,
    view: Facts,
    exceptions: tuple[RuleException, ...],
    ctx: _Context,
) -> tuple[str, ...]:
    """Reasons of the owner's exceptions that drop *rule* for this call.

    An exception takes the commands it covers out of what the rule sees (for
    a file tool: the paths it covers).  The rule is dropped when it does not
    fire on what is left, and always when nothing is left.  So a rule that
    fired on something no single command owns (``dynamic_shell``, a variable
    that is set, a structured argument) is dropped only when every command
    the rule sees is covered.

    For a rule that looks at paths, an exception with a place (``cwd_under``,
    ``repo_root``) reaches only the paths that lie in that place: ``rm -rf
    ~/Documents`` run in the excepted directory keeps its path, and so does
    a redirection the shell opens somewhere else.  A covered command with
    such a path stays in view with it.  Empty when the rule stands.
    """
    if not exceptable(rule.id):
        return ()
    zones = [
        (
            _area(e.cwd_under, (), e.repo_root, _NO_BASE, facts, lenient=False),
            e,
        )
        for e in exceptions
        if fnmatchcase(rule.id, e.rule)
        and (not e.tools or any(fnmatchcase(facts.tool, tool) for tool in e.tools))
    ]
    # A place that resolves to a whole filesystem is no place.
    zones = [
        (zone, e)
        for zone, e in zones
        if zone is None or not any(_root_directory(d) for d in zone.under)
    ]
    if not zones:
        return ()
    # An exception's ``when`` holding spares the call.
    inner = replace(ctx, base=None, area=None, fires=False)
    reads = _reads_paths(rule.predicate)
    used: dict[str, None] = {}

    def covering(
        directory: str, where: str, alone: Callable[[], Facts]
    ) -> tuple[_Area | None] | None:
        """The place of the exception that covers what is done in *directory*."""
        for zone, exception in zones:
            if zone is not None and not _inside(
                directory, where, zone, facts, ctx.roots
            ):
                continue
            when = exception.when
            if when is None or _holds(when, alone(), inner):
                used[exception.reason] = None
                return (zone,)
        return None

    made_in = _made_in(facts)
    commands: tuple[SimpleCommand, ...] = ()
    paths: tuple[PathFact, ...] = ()
    if facts.commands:
        visible = {id(command) for command in view.commands}
        gone: dict[int, _Area | None] = {}
        for index, command in enumerate(facts.commands):
            here = command.cwd or made_in

            def alone(index: int = index, command: SimpleCommand = command) -> Facts:
                own = tuple(path for path in facts.paths if path.source == index)
                return replace(facts, commands=(command,), paths=own)

            if id(command) in visible:
                found = covering(here, here, alone)
                if found is not None:
                    gone[index] = found[0]
        if not gone:
            return ()

        def stays(path: PathFact) -> bool:
            if path.source not in gone:
                return True
            zone = gone[path.source]
            if zone is None or not reads:
                return False
            # A redirection belongs to the directory the shell is in.
            there = path.cwd or made_in
            outside = not _inside(there, there, zone, facts, ctx.roots)
            return outside or _beside(path, zone, facts, ctx.roots)

        paths = tuple(path for path in view.paths if stays(path))
        kept = {path.source for path in paths}
        commands = tuple(
            command
            for index, command in enumerate(facts.commands)
            if id(command) in visible and (index not in gone or index in kept)
        )
    elif view.paths:

        def only(path: PathFact) -> Callable[[], Facts]:
            return lambda: replace(facts, paths=(path,))

        def remains(path: PathFact) -> bool:
            found = covering(made_in, path.path, only(path))
            if found is None:
                return True
            zone = found[0]
            return reads and zone is not None and _beside(path, zone, facts, ctx.roots)

        paths = tuple(path for path in view.paths if remains(path))
        if len(paths) == len(view.paths):
            return ()
    elif covering(made_in, made_in, lambda: facts) is None:
        return ()
    if commands or paths:
        rest = replace(facts, commands=commands, paths=paths)
        if _holds(rule.predicate, rest, ctx) != rule.obligation:
            return ()  # it still fires on what no exception covers
    return tuple(used)


#: What is said of a project rule that could not be judged: nothing of it.
UNJUDGED_PROJECT_RULE = (
    "a rule of the project ledger could not be evaluated "
    "(ember-gate check, run in that directory, says which)"
)


def _unjudged(rule: Rule, exc: Exception) -> tuple[str, str]:
    """The failure of one rule: in full, and as it may be printed.

    A rule of a project ledger is named and quoted in the full text only.
    Its id and whatever the error repeats of its patterns were written in
    the repository, and the hook prints nothing a repository wrote.
    """
    detail = f"{type(exc).__name__}: {exc}"[:_ERROR_CHARS]
    full = f"rule {rule.id} could not be evaluated: {detail}"
    return full, UNJUDGED_PROJECT_RULE if rule.origin == "project" else full


def evaluate(
    rules: Iterable[Rule],
    facts: Facts,
    history: History | None = None,
    *,
    now: float | None = None,
    exceptions: Iterable[RuleException] = (),
    repo_root: RepoFinder | None = None,
) -> Decision:
    """Decide what the ledger says about one call.

    Parameters
    ----------
    rules:
        Active rules (expiry and the unconfirmed cap already applied; see
        :func:`ember_armor.ledger.store.load_rules`).
    facts:
        Facts extracted from the proposed call.
    history:
        Earlier calls of the session, for ``not_preceded_by`` and
        ``count_exceeds``.  ``None`` means no earlier calls.
    now:
        Current time in epoch seconds (for ``within_seconds``).
    exceptions:
        The owner's exceptions in force (``exceptions`` in ``config.json``).
    repo_root:
        ``repo_root(directory)`` giving the root of the nearest enclosing
        git repository of a normalised directory, ``None`` when there is
        none; it may raise :class:`OSError`.  Defaults to a lookup on the
        filesystem (:mod:`ember_armor.ledger.repo`), which runs only when a
        rule or an exception with ``repo_root`` has to be judged.

    Returns
    -------
    Decision
        ``none`` when no rule fired, otherwise the most restrictive effect
        with every rule that fired, strongest first.  ``excepted`` names the
        rules an exception dropped.  ``error`` is set when a repository
        lookup failed (the scope it was needed for then counts as holding
        for a rule and as not holding for an exception) and when a rule
        could not be judged (it does not fire; the others are judged all
        the same).  ``said`` is the error without the words of a project
        rule, when that differs.
    """
    moment = time.time() if now is None else now
    past = None if history is None else _Session(history)
    roots = _Roots(repo_root, facts.windows, _created_repositories(facts))
    exceptions = tuple(exceptions)
    fired: list[FiredRule] = []
    excepted: list[ExceptedRule] = []
    failures: list[tuple[str, str]] = []
    possible: list[str] = []
    # The rule for unknown directories is judged after the others: it asks
    # when one of them would have fired where the gate could not see.
    deferred: list[Rule] = []

    def judge(rule: Rule, facts: Facts, ctx_possible: tuple[str, ...]) -> None:
        # Each rule is judged on its own: one that cannot be judged is a
        # failure of the gate, and the rules after it are still judged.
        try:
            applies = rule.applies
            if applies.tools and not any(
                fnmatchcase(facts.tool, tool) for tool in applies.tools
            ):
                return
            area = None
            if applies.directories:
                area = _area(
                    applies.cwd_under,
                    applies.cwd_not_under,
                    applies.repo_root,
                    rule.base,
                    facts,
                    lenient=True,
                )
            view, maybe = _view(facts, area, roots)
            ctx = _Context(
                rule.base,
                past,
                moment,
                roots,
                area,
                ctx_possible,
                fires=not rule.obligation,
            )
            if view is None or _holds(rule.predicate, view, ctx) == rule.obligation:
                # Not fired on what is in scope.  Would it have, where the
                # directory is not known?
                if maybe is not None and (
                    _holds(rule.predicate, maybe, ctx) != rule.obligation
                ):
                    possible.append(rule.id)
                return
        except Exception as exc:
            failures.append(_unjudged(rule, exc))
            return
        reasons: tuple[str, ...] = ()
        try:
            if exceptions:
                reasons = _excepted(rule, facts, view, exceptions, ctx)
        except Exception as exc:
            # The rule fired; an exception that cannot be judged drops nothing.
            failures.append(_unjudged(rule, exc))
        if reasons:
            from ember_armor.ledger.exceptions import ExceptedRule

            excepted.extend(ExceptedRule(rule.id, reason) for reason in reasons)
            return
        fired.append(
            FiredRule(
                rule.id,
                rule.text,
                rule.source,
                rule.effect,
                rule.origin,
                rule.confirmed,
            )
        )

    for rule in rules:
        if isinstance(rule.predicate, UnknownDirectoryPred):
            deferred.append(rule)
        else:
            judge(rule, facts, ())
    if deferred:
        # For the owner's exceptions, what ran in an unknown directory is
        # taken to have run where the call was made: that is the place the
        # owner can name.
        at_home = _at_home(facts)
        for rule in deferred:
            judge(rule, at_home, tuple(dict.fromkeys(possible)))
    full = [*roots.errors, *(failure[0] for failure in failures)]
    words = [*roots.errors, *(failure[1] for failure in failures)]
    error = "; ".join(dict.fromkeys(full)) or None
    said = "; ".join(dict.fromkeys(words)) or None
    fired.sort(key=lambda rule: -SEVERITY[rule.effect])
    effect = fired[0].effect if fired else "none"
    return Decision(
        effect,
        tuple(fired),
        error,
        tuple(excepted),
        None if said == error else said,
        tuple(dict.fromkeys(possible)),
    )


def _at_home(facts: Facts) -> Facts:
    """The call with every unknown directory read as the call's own."""
    commands = tuple(
        replace(c, cwd="") if c.cwd == UNKNOWN_DIR else c for c in facts.commands
    )
    paths = tuple(
        replace(p, cwd="") if p.cwd == UNKNOWN_DIR else p for p in facts.paths
    )
    # (``cwd`` is not part of a command's or a path's identity, so the
    # tuples are not compared.)
    if UNKNOWN_DIR not in {c.cwd for c in facts.commands} | {
        p.cwd for p in facts.paths
    }:
        return facts
    return replace(facts, commands=commands, paths=paths)
