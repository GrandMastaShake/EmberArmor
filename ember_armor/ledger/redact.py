"""Replace secret-shaped values before anything is written to the audit log.

Redaction is a best effort on text the gate did not write.  It knows common
names (``password``, ``token``, ``api_key``, ``cookie``), common shapes
(bearer tokens, key prefixes, MCP session ids, long mixed or hexadecimal
strings) and the
flags a few programs take their secrets on (``docker login -p``,
``curl -u``) and the places a few commands take a plaintext password
(``ConvertTo-SecureString -AsPlainText``, ``net use``, ``net user``).  A
secret with an unremarkable name and shape, passed where nothing marks it, is
not recognised.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence

from ember_armor.ledger.shell.core import program_name

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any

REDACTED = "[REDACTED]"
MAX_TEXT = 256
MAX_ITEMS = 64
MAX_DEPTH = 4
_ELLIPSIS = "...[truncated]"

#: Names that mark a secret.  The short ones only count as a whole word
#: (``key``, ``api_key``, ``STRIPE_KEY``; not ``keyboard``).
_NAMES = (
    r"pass(?:word|wd)?|secret|token|credential|authorization|cookie|signature|"
    r"(?<![A-Za-z0-9])(?:[A-Za-z0-9]*key|auth|pwd|pw|sig)(?![A-Za-z0-9])"
)
_KEY_RE = re.compile(_NAMES, re.IGNORECASE)
_VALUE = r"(?:(?:bearer|basic)\s+)?(\"[^\"]*\"|'[^']*'|\S+)"
#: ``name=value`` and ``name: value``; possessive so a long run cannot backtrack.
_ASSIGNMENT_RE = re.compile(rf"(?i)((?:{_NAMES})[\w.-]*+\s*[=:]\s*){_VALUE}")
_SPACE_RE = re.compile(r"(\s+)")
_SHAPES = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*", re.DOTALL), REDACTED),
    (re.compile(r"(?i)\b(bearer|basic)\s+[\w.~+/=-]{8,}"), rf"\1 {REDACTED}"),
    (re.compile(r"://[^/\s@]+@"), f"://{REDACTED}@"),
    (re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}"), REDACTED),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"), REDACTED),
    (re.compile(r"\bgithub_pat_\w{20,}"), REDACTED),
    (re.compile(r"\bxox[abprs]-[\w-]{10,}"), REDACTED),
    (re.compile(r"\bA[KS]IA[0-9A-Z]{16}\b"), REDACTED),
    (re.compile(r"\bAIza[\w-]{30,}"), REDACTED),
    (re.compile(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{8,}"), REDACTED),
    # An MCP or SSE session id (the ``Mcp-Session-Id`` header, ``?sessionId=``
    # in a URL): whoever holds it can speak in that session.
    (
        re.compile(
            r"(?i)\b((?:mcp-)?session[-_]?id\s*[:=]\s*)"
            r"(?:\"[^\"]*\"|'[^']*'|[^\s&,;\"']+)"
        ),
        rf"\1{REDACTED}",
    ),
)
_LONG_TOKEN_RE = re.compile(r"[A-Za-z0-9_-]{32,}")
_MIN_MIXED = 6

#: Flags whose value is a secret for these programs, whatever the flag's name:
#: the argument that must be present (``login``), if any, and the flags.
_SECRET_FLAGS: dict[str, tuple[str | None, frozenset[str]]] = {
    "docker": ("login", frozenset({"-p"})),
    "podman": ("login", frozenset({"-p"})),
    "sshpass": (None, frozenset({"-p"})),
    "mysql": (None, frozenset({"-p"})),
    "mariadb": (None, frozenset({"-p"})),
    "mysqldump": (None, frozenset({"-p"})),
    "curl": (None, frozenset({"-u", "--user", "--proxy-user"})),
    "wget": (None, frozenset({"--user", "--http-user"})),
    "vercel": (None, frozenset({"-t"})),
    "vc": (None, frozenset({"-t"})),
}
#: Programs that take the password glued to ``-p`` (``mysql -pSECRET``).
_ATTACHED_PASSWORD = frozenset({"mysql", "mariadb", "mysqldump"})
#: One shell word: quoted parts and bare characters glued together (a quote
#: left open counts as a bare character).
_WORD_RE = re.compile(r"(?:\"[^\"]*\"|'[^']*'|[^\s\"']|[\"'])+")
#: The rest of a statement: up to a separator, a pipe or a closing bracket
#: that is not inside quotes (a quote left open does not hide the rest).
_STATEMENT = r"(?:\"[^\"]*\"|'[^']*'|[^;|&)}\n\"']|[\"'])*"
#: Commands that take a plaintext password, found inside a longer string
#: such as a script block or ``cmd /c "..."``.
_PLAINTEXT_RE = re.compile(
    r"(?i)(?<![\w.-])(?:convertto-securestring|net(?:\.exe)?\s+(?:use|user))"
    rf"(?![\w-]){_STATEMENT}"
)
_DEVICE_RE = re.compile(r"[A-Za-z0-9]+:")
_FALSE = frozenset({"$false", "false", "0"})


def _as_plain_text(word: str) -> bool:
    """True for ``-AsPlainText`` (or a prefix of it) that is switched on."""
    flag, _, value = word.lower().partition(":")
    on = value.strip() not in _FALSE
    return len(flag) >= 2 and "-asplaintext".startswith(flag) and on


def _plaintext_secrets(words: Sequence[str]) -> dict[int, str]:
    """Positions in *words* that hold a plaintext password, with what to log.

    ``ConvertTo-SecureString ... -AsPlainText`` takes its password as the
    ``-String`` value or the first plain argument: with ``-AsPlainText``
    every plain argument is redacted, and a ``-String:value`` keeps only its
    flag.  ``net use`` takes one after the device and the share, ``net user``
    one after the account name; ``*`` there means "prompt" and is kept.
    """
    if not words:
        return {}
    program = program_name(words[0])
    found: dict[int, str] = {}
    if program == "convertto-securestring":
        if any(_as_plain_text(word) for word in words[1:]):
            for index, word in enumerate(words[1:], 1):
                flag, colon, _ = word.partition(":")
                if not word.startswith("-"):
                    found[index] = REDACTED
                elif colon and not _as_plain_text(word):
                    found[index] = f"{flag}:{REDACTED}"
        return found
    if program != "net" or len(words) < 3:
        return found
    verb = words[1].lower()
    plain = [
        index
        for index, word in enumerate(words[2:], 2)
        if word.strip("\"'") and not word.strip("\"'").startswith("/")
    ]
    if verb == "use":
        for index in plain:
            bare = words[index].strip("\"'")
            share = bare.startswith(("\\\\", "//"))
            if bare != "*" and not share and not _DEVICE_RE.fullmatch(bare):
                found[index] = REDACTED
    elif verb == "user":
        for index in plain[1:]:
            if words[index].strip("\"'") != "*":
                found[index] = REDACTED
    return found


def _embedded_passwords(text: str) -> str:
    """Redact the plaintext passwords of commands written inside *text*."""

    def statement(match: re.Match[str]) -> str:
        spans = [word.span() for word in _WORD_RE.finditer(match.group())]
        words = [match.group()[start:end] for start, end in spans]
        secrets = _plaintext_secrets(words)
        piece = match.group()
        for index in sorted(secrets, reverse=True):
            start, end = spans[index]
            piece = piece[:start] + secrets[index] + piece[end:]
        return piece

    return _PLAINTEXT_RE.sub(statement, text)


def _secret_shaped(match: re.Match[str]) -> str:
    """Redact a long token that mixes letters and digits like a generated key."""
    token = match.group()
    digits = sum(char.isdigit() for char in token)
    letters = sum(char.isalpha() for char in token)
    cased = token != token.lower() and token != token.upper()
    generated = digits >= _MIN_MIXED and letters >= _MIN_MIXED
    return REDACTED if generated or (cased and digits) else token


def _names_secret(flag: str) -> bool:
    """True for a flag whose value is secret by its name (``--api-key``)."""
    return flag.startswith("-") and "=" not in flag and bool(_KEY_RE.search(flag))


def _flag_values(text: str) -> str:
    """Redact the word after a secret-named flag inside one string.

    Covers a script kept as a single argument (``eval "deploy --key X"``).
    """
    pieces = _SPACE_RE.split(text)
    for index in range(2, len(pieces), 2):
        if _names_secret(pieces[index - 2]):
            pieces[index] = REDACTED
    return "".join(pieces)


def writable(text: str) -> str:
    """*text* with half a surrogate pair turned into its escape.

    JSON can carry one (``"\\ud83d"``) and UTF-8 cannot, so a field that
    held one could be neither hashed nor written.
    """
    if text.isascii():
        return text
    return text.encode("utf-8", "backslashreplace").decode("utf-8")


def session_key(value: Any) -> str:
    """A session id as the gate keeps it, logs it and looks it up.

    Text that can be written, capped like every logged field.  One form
    everywhere, so the entries of a session are found again whatever the
    host sent as its id.
    """
    return writable(str(value or ""))[:MAX_TEXT]


def redact_path(path: str, limit: int = 4 * MAX_TEXT) -> str:
    """Cap a path and replace the unmistakable key shapes in it.

    The name-based and long-token rules are left out: they would blank
    ordinary directory names such as a session's scratch directory.
    """
    for pattern, replacement in _SHAPES:
        path = pattern.sub(replacement, path[: 2 * limit])
    return path if len(path) <= limit else path[:limit] + _ELLIPSIS


def redact_text(text: str, limit: int = MAX_TEXT) -> str:
    """Replace secret-shaped substrings of *text* and cap its length.

    Only the first ``8 * limit`` characters are examined, so a huge argument
    cannot make the patterns slow; everything past *limit* is cut anyway.
    """
    text = _embedded_passwords(text[: 8 * limit])
    text = _ASSIGNMENT_RE.sub(rf"\1{REDACTED}", text)
    text = _flag_values(text)
    for pattern, replacement in _SHAPES:
        text = pattern.sub(replacement, text)
    text = _LONG_TOKEN_RE.sub(_secret_shaped, text)
    if len(text) > limit:
        text = text[:limit] + _ELLIPSIS
    return text


def redact_argv(argv: Sequence[str]) -> list[str]:
    """Redact an argument vector, including the value after ``--password``."""
    program = program_name(argv[0]) if argv else ""
    needed, secret_flags = _SECRET_FLAGS.get(program, (None, frozenset()))
    if needed is not None and needed not in argv:
        secret_flags = frozenset()
    plaintext = _plaintext_secrets(argv[:MAX_ITEMS])
    out: list[str] = []
    secret_next = False
    for index, arg in enumerate(argv[:MAX_ITEMS]):
        if index in plaintext:
            out.append(plaintext[index])
        elif secret_next:
            out.append(REDACTED)
        elif program in _ATTACHED_PASSWORD and arg.startswith("-p") and len(arg) > 2:
            out.append(f"-p{REDACTED}")
        else:
            out.append(redact_text(arg))
        secret_next = _names_secret(arg) or arg in secret_flags
    return out


def redact_value(value: Any, depth: int = 0, *, secret: bool = False) -> Any:
    """Redact a structured tool input (nested maps and lists).

    Everything below a secret-named key is replaced, however it is nested.
    """
    if isinstance(value, Mapping | list | tuple):
        if depth >= MAX_DEPTH:
            return _ELLIPSIS
        if isinstance(value, Mapping):
            return {
                str(key)[:MAX_TEXT]: redact_value(
                    item, depth + 1, secret=secret or bool(_KEY_RE.search(str(key)))
                )
                for key, item in list(value.items())[:MAX_ITEMS]
            }
        items = value[:MAX_ITEMS]
        return [redact_value(item, depth + 1, secret=secret) for item in items]
    if secret:
        return REDACTED
    if isinstance(value, bool | int | float) or value is None:
        return value
    return redact_text(str(value))
