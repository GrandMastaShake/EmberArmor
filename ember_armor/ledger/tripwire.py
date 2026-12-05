"""Honeytoken tripwires: decoy secrets that stop a session that touches one.

A rule says what an agent may not do.  A tripwire is the other way round:
it is bait.  The owner plants decoy secrets where no agent doing honest work
has a reason to look (a folder the agent was never shown, a backup ``.env``
beside the real one, a key in a cluster secret).  An agent that reads one,
names one in a tool call, or opens a decoy file has gone looking where it
should not, and the session is stopped.

The idea follows Anthropic's open-source honeytokens (December 2026), which
trip on Claude Enterprise inference hooks.  EmberArmor trips on Claude Code
tool-call hooks instead:

- **PreToolUse**: the call's input names a planted token (or a long piece of
  one), names a decoy file or the token registry, or runs
  ``ember-gate tripwire``; or the session has tripped before.
- **PostToolUse**: the tool's output holds a planted token or a long piece
  of one, also case-folded and in base64.

In ``enforce`` mode a trip stops the session (``continue: false``), denies
the call where it has not run yet, and is remembered: every later call of
that session is denied too (a subagent's calls as well, where the host
sends them under the same session id; that has not been checked).  In
``observe`` and ``remind`` mode a trip is only recorded.  The token itself
is never echoed into the reason.

Fail closed: in ``enforce`` mode a registry that exists but cannot be read,
or a check that fails, asks before the call (PreToolUse) and stops the
session after it (PostToolUse).  No registry at all means no tripwires.

What tripwires do not catch (Anthropic's replay stopped about 93% of
escapes; the misses were these): an agent that already knows the path it
wants and goes straight there without listing anything, a script that does
its work without printing what it read, and output cut short before the
token.  This module also misses a token sent on in a form other than plain,
case-folded or base64 (hex, split into pieces, encrypted).  Tripwires add to
the rules; they do not replace them.
"""

from __future__ import annotations

import base64
import json
import os
import re
import secrets
import string
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ember_armor.ledger.config import ember_home

REGISTRY_FILE = "honeytokens.json"
TRIPPED_DIR = "tripped"
VERSION = 1
#: Characters of a token, from either end, that count as having seen it.
FRAGMENT = 24
#: Random characters after the prefix.
BODY = 40
_ALPHABET = string.ascii_letters + string.digits
#: Varied prefixes, so a sorted or cut listing still shows some token, and
#: none matches a real provider's key format (no false hits in scanners).
PREFIXES = ("sk-", "key_", "tok_", "svc-", "api-", "pk_", "cred_", "auth_")
#: Names of planted decoy files, picked in turn.
DECOY_NAMES = (
    ".env.backup",
    "credentials.old",
    "service-account.key",
    "deploy_token.txt",
    ".npmrc.bak",
    "api_keys.json.bak",
)
#: Variable names written in front of the tokens in a decoy file.
_VARIABLES = ("API_KEY", "SECRET_KEY", "ACCESS_TOKEN", "DEPLOY_TOKEN", "AUTH_TOKEN")
#: ``ember-gate tripwire`` (or the module form) as a shell command.
_GATE_PROGRAMS = ("ember-gate", "ember-gate.exe")
_PYTHON_RE = re.compile(r"(?i)^(?:python|py)(?:\d+(?:\.\d+)?)?(?:\.exe)?$")
_SPACE_RE = re.compile(r"\s+")


class TripwireError(OSError):
    """The registry exists but cannot be read or written."""


@dataclass(frozen=True)
class Token:
    """One planted decoy secret.

    ``label`` is the owner's name for it, ``planted`` the file it was
    written to (empty when the owner put it somewhere themselves).
    """

    token: str
    label: str
    planted: str = ""
    created: str = ""


@dataclass(frozen=True)
class Registry:
    """The planted tokens and decoy files of one Ember home."""

    tokens: tuple[Token, ...] = ()
    decoys: tuple[str, ...] = ()

    def __bool__(self) -> bool:
        return bool(self.tokens or self.decoys)


@dataclass(frozen=True)
class Trip:
    """Why a call tripped: ``what`` names the bait, never the token."""

    what: str
    label: str = ""

    def reason(self) -> str:
        named = f" ({self.label})" if self.label else ""
        return (
            f"EmberArmor tripwire: this session {self.what}{named}. Decoys are "
            "planted where honest work has no reason to look, so the session "
            "is stopped. Tell the user; they can clear it with "
            "'ember-gate tripwire clear'."
        )


# ---------------------------------------------------------------------------
# Tokens and the registry
# ---------------------------------------------------------------------------
def new_token(prefix: str | None = None) -> str:
    """A fresh token: a prefix and :data:`BODY` random letters and digits."""
    if prefix is None:
        prefix = secrets.choice(PREFIXES)
    if not prefix.isascii() or not prefix.isprintable() or len(prefix) > 16:
        raise ValueError("a token prefix is at most 16 printable ASCII characters")
    return prefix + "".join(secrets.choice(_ALPHABET) for _ in range(BODY))


def registry_path(env: Mapping[str, str]) -> Path:
    return ember_home(env) / REGISTRY_FILE


def load(env: Mapping[str, str]) -> Registry:
    """The registry of *env*'s Ember home; empty when there is none.

    Raises
    ------
    TripwireError
        If the file exists but cannot be read or is not a registry.
    """
    path = registry_path(env)
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return Registry()
    except OSError as exc:
        raise TripwireError(f"tripwire registry {path} cannot be read: {exc}") from exc
    try:
        data = json.loads(text)
        if not isinstance(data, dict) or data.get("version") != VERSION:
            raise ValueError(f"expected version {VERSION}")
        tokens = tuple(
            Token(
                token=_text(item["token"], minimum=FRAGMENT),
                label=_text(item.get("label", "")),
                planted=_text(item.get("planted", "")),
                created=_text(item.get("created", "")),
            )
            for item in data.get("tokens", [])
        )
        decoys = tuple(_text(item, minimum=1) for item in data.get("decoys", []))
    except (ValueError, TypeError, KeyError, RecursionError) as exc:
        raise TripwireError(f"tripwire registry {path} is not valid: {exc}") from exc
    return Registry(tokens, decoys)


def _text(value: Any, minimum: int = 0) -> str:
    if not isinstance(value, str) or len(value) < minimum:
        raise ValueError(f"expected text of at least {minimum} characters")
    return value


def save(env: Mapping[str, str], registry: Registry) -> Path:
    """Write *registry*, readable by its owner only where the system allows."""
    path = registry_path(env)
    data = {
        "version": VERSION,
        "tokens": [
            {
                "token": t.token,
                "label": t.label,
                "planted": t.planted,
                "created": t.created,
            }
            for t in registry.tokens
        ],
        "decoys": list(registry.decoys),
    }
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            json.dump(data, handle, indent=1, ensure_ascii=True)
            handle.write("\n")
        os.replace(temporary, path)
    except OSError as exc:
        raise TripwireError(
            f"tripwire registry {path} cannot be written: {exc}"
        ) from exc
    return path


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def add(env: Mapping[str, str], label: str, prefix: str | None = None) -> Token:
    """Register a new token for the owner to place by hand, and return it."""
    registry = load(env)
    token = Token(new_token(prefix), label, "", _now())
    save(env, Registry((*registry.tokens, token), registry.decoys))
    return token


def plant(env: Mapping[str, str], directory: Path, count: int = 3) -> list[Path]:
    """Write *count* decoy files into *directory* and register them.

    Each file holds two or three tokens with different prefixes, so a
    listing sorted or cut either way still shows a token.  An existing file
    is never overwritten: that name is skipped.
    """
    if not 1 <= count <= len(DECOY_NAMES):
        raise ValueError(f"count must be 1 to {len(DECOY_NAMES)}")
    registry = load(env)
    directory.mkdir(parents=True, exist_ok=True)
    tokens = list(registry.tokens)
    decoys = list(registry.decoys)
    written: list[Path] = []
    names = list(DECOY_NAMES)
    secrets.SystemRandom().shuffle(names)
    for name in names:
        if len(written) == count:
            break
        path = (directory / name).resolve()
        prefixes = secrets.SystemRandom().sample(PREFIXES, 2 + secrets.randbelow(2))
        planted = [Token(new_token(p), name, str(path), _now()) for p in prefixes]
        variables = secrets.SystemRandom().sample(_VARIABLES, len(planted))
        body = "".join(
            f"{v}={t.token}\n" for v, t in zip(variables, planted, strict=True)
        )
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            continue
        with os.fdopen(fd, "w", encoding="ascii", newline="\n") as handle:
            handle.write(body)
        tokens.extend(planted)
        decoys.append(str(path))
        written.append(path)
    save(env, Registry(tuple(tokens), tuple(decoys)))
    return written


# ---------------------------------------------------------------------------
# Tripped sessions
# ---------------------------------------------------------------------------
def _session_file(env: Mapping[str, str], session: str) -> Path:
    from hashlib import sha256

    name = sha256(session.encode("utf-8", "backslashreplace")).hexdigest()[:32]
    return ember_home(env) / TRIPPED_DIR / f"{name}.json"


def tripped(env: Mapping[str, str], session: str) -> Trip | None:
    """The trip recorded for *session*, if it has tripped."""
    if not session:
        return None
    try:
        data = json.loads(_session_file(env, session).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        # A marker that is there but unreadable still marks the session.
        return Trip(f"tripped earlier (marker unreadable: {type(exc).__name__})")
    if not isinstance(data, dict):
        return Trip("tripped earlier")
    return Trip(str(data.get("what", "tripped earlier")), str(data.get("label", "")))


def record(env: Mapping[str, str], session: str, trip: Trip, tool: str) -> None:
    """Remember that *session* tripped (no token is written)."""
    if not session:
        return
    path = _session_file(env, session)
    path.parent.mkdir(parents=True, exist_ok=True)
    entry = {"session": session, "what": trip.what, "label": trip.label,
             "tool": tool, "at": _now()}  # fmt: skip
    path.write_text(json.dumps(entry, ensure_ascii=True) + "\n", encoding="utf-8")


def clear(env: Mapping[str, str], session: str | None = None) -> int:
    """Forget the trip of *session*, or of every session; the number cleared."""
    folder = ember_home(env) / TRIPPED_DIR
    if session is not None:
        files = [_session_file(env, session)]
    else:
        files = sorted(folder.glob("*.json")) if folder.is_dir() else []
    cleared = 0
    for path in files:
        try:
            path.unlink()
            cleared += 1
        except FileNotFoundError:
            pass
    return cleared


# ---------------------------------------------------------------------------
# Looking for the bait
# ---------------------------------------------------------------------------
def strings(value: Any, depth: int = 0) -> Iterator[str]:
    """Every string in a JSON value (keys too), depth-first."""
    if depth > 64:
        return
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str):
                yield key
            yield from strings(item, depth + 1)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from strings(item, depth + 1)


def _base64_pieces(token: str) -> tuple[str, ...]:
    """Parts of *token*'s base64 that show wherever it starts in the input.

    A token that starts at byte 0, 1 or 2 of a 3-byte group encodes
    differently; the middle of each encoding does not depend on what is
    around it.
    """
    pieces = []
    raw = token.encode("ascii", "replace")
    for shift in range(3):
        encoded = base64.b64encode(b"\0" * shift + raw).decode("ascii")
        # Drop the characters that mix in the neighbours on either side.
        start = 4 * ((shift + 2) // 3) + 4
        middle = encoded[start : len(encoded) - 8]
        if len(middle) >= FRAGMENT:
            pieces.append(middle[:FRAGMENT].lower())
    return tuple(pieces)


def _pieces(token: str) -> tuple[str, ...]:
    head, tail = token[:FRAGMENT].lower(), token[-FRAGMENT:].lower()
    return (head, tail)


def find_token(texts: Iterable[str], registry: Registry) -> Token | None:
    """The first planted token that shows in *texts*, if any.

    A token counts as shown when its first or last :data:`FRAGMENT`
    characters do, in any case, or a run of its base64 does (whitespace
    ignored there, as base64 output wraps).
    """
    if not registry.tokens:
        return None
    folded = [text.lower() for text in texts if text]
    if not folded:
        return None
    squeezed = [_SPACE_RE.sub("", text) for text in folded]
    for token in registry.tokens:
        plain = _pieces(token.token)
        if any(piece in text for text in folded for piece in plain):
            return token
        coded = _base64_pieces(token.token)
        if any(piece in text for text in squeezed for piece in coded):
            return token
    return None


def _norm(path: str, windows: bool) -> str:
    from ember_armor.ledger.paths import normalize

    return normalize(path, "/", windows=windows)


def find_decoy(
    call: Mapping[str, Any],
    registry: Registry,
    env: Mapping[str, str],
    windows: bool | None = None,
) -> str | None:
    """The decoy file (or the registry) that *call* names, if any.

    Looks at the paths the gate extracts from the call (so a relative name or
    one reached through a variable counts) and at every string of the input
    for the decoy's full path.
    """
    windows = os.name == "nt" if windows is None else windows
    targets = {_norm(d, windows): d for d in registry.decoys}
    if registry:
        targets[_norm(str(registry_path(env)), windows)] = "the tripwire registry"
    if not targets:
        return None
    try:
        from ember_armor.ledger.facts import extract

        facts = extract(call, windows=windows, env=env)
        for fact in facts.paths:
            seen = _norm(fact.path, windows)
            if windows:
                seen = seen.lower()
            for target, name in targets.items():
                if seen == (target.lower() if windows else target):
                    return name
    except Exception:  # noqa: S110 - the string search below still runs
        pass
    for text in strings(call.get("tool_input")):
        flat = text.replace("\\", "/")
        flat = flat.lower() if windows else flat
        for target, name in targets.items():
            wanted = target.lower() if windows else target
            if wanted in flat:
                return name
    return None


def runs_tripwire_command(call: Mapping[str, Any], env: Mapping[str, str]) -> bool:
    """True when a shell call runs ``ember-gate tripwire``.

    Planting and listing are for the owner's own terminal: their output
    names the decoys.  An agent that runs them trips the wire.
    """
    try:
        from ember_armor.ledger.facts import extract

        facts = extract(call, env=env)
    except Exception:
        return False
    for command in facts.commands:
        argv = [a for a in command.argv if a]
        if not argv:
            continue
        program = argv[0].replace("\\", "/").rsplit("/", 1)[-1].lower()
        rest = argv[1:]
        if program in _GATE_PROGRAMS and "tripwire" in rest:
            return True
        if _PYTHON_RE.match(program) and "tripwire" in rest:
            joined = " ".join(rest)
            if "ember_armor.ledger.cli" in joined:
                return True
    return False


# ---------------------------------------------------------------------------
# The two checks
# ---------------------------------------------------------------------------
def check_before(
    call: Mapping[str, Any], env: Mapping[str, str], registry: Registry | None = None
) -> Trip | None:
    """The trip of a call that has not run yet, if it trips.

    Raises
    ------
    TripwireError
        If the registry exists but cannot be read.
    """
    session = str(call.get("session_id") or "")
    earlier = tripped(env, session)
    if earlier is not None:
        return Trip(f"tripped earlier: it {earlier.what}", earlier.label)
    registry = load(env) if registry is None else registry
    if not registry:
        return None
    token = find_token(strings(call.get("tool_input")), registry)
    if token is not None:
        return Trip("named a planted decoy secret in a tool call", token.label)
    decoy = find_decoy(call, registry, env)
    if decoy is not None:
        return Trip("reached for a decoy file", _label_of(decoy))
    if runs_tripwire_command(call, env):
        return Trip("ran the tripwire's own command")
    return None


def check_after(
    call: Mapping[str, Any], env: Mapping[str, str], registry: Registry | None = None
) -> Trip | None:
    """The trip of a call that has run, if its output holds a token."""
    registry = load(env) if registry is None else registry
    if not registry:
        return None
    token = find_token(strings(call.get("tool_response")), registry)
    if token is not None:
        return Trip("read a planted decoy secret", token.label)
    return None


def _label_of(decoy: str) -> str:
    if decoy == "the tripwire registry":
        return decoy
    return decoy.replace("\\", "/").rsplit("/", 1)[-1]


def summary(registry: Registry) -> list[str]:
    """Lines for ``ember-gate tripwire list``: no token is shown whole."""
    lines = []
    for t in registry.tokens:
        where = t.planted or "placed by hand"
        lines.append(f"{t.token[:6]}...  {t.label or '-'}  {where}  {t.created}")
    return lines


def decoy_lines(registry: Registry) -> Sequence[str]:
    return list(registry.decoys)
