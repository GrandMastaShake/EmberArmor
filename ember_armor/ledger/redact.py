"""Replace secret-shaped values before anything is written to the audit log.

Redaction is a best effort on text the gate did not write.  It knows common
names (``password``, ``token``, ``api_key``, ``cookie``), also as XML
elements (``<password>x</password>``) and in name and value entries, common shapes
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
#: What joins a name to its value: ``=``, ``:``, the ``=>`` of Ruby, Perl
#: and PHP (``password => "x"``), the ``:=`` of Go and make, and the arrows
#: ``==>``, ``->`` and ``<=``; the longer ones are tried first so their ``>``
#: or ``=`` is never taken for the value.  A second ``=`` or ``>`` standing
#: alone after it (``password = > x``, ``password : = x``) is part of it too.
_JOIN = r"(?:==>|=>|->|<=|:=|[=:])(?:\s*[=>](?=\s))?"
#: The end of a quoted name: ``"password": "x"`` (JSON), ``'api_key' =>``,
#: ``$cfg["password"] =`` and ``cfg[password] =``.
_NAME_END = r"""(?:["']\]?|\])?"""
#: ``name=value``, ``name: value`` and ``name => value``, with the name
#: quoted or not and a value opened by ``[`` (``password => ["x"]``);
#: possessive so a long run cannot backtrack.
_ASSIGNMENT_RE = re.compile(
    rf"(?i)((?:{_NAMES})[\w.-]*+{_NAME_END}\s*{_JOIN}\s*(?:\[\s*)?){_VALUE}"
)
_SPACE_RE = re.compile(r"(\s+)")
#: The ``-`` or ``_`` inside a name, also as ``%5F`` in a URL's query.
_DASH = r"(?:[-_]|%5f)"
#: A session id's name: ``sessionId``, ``session_id``, ``Mcp-Session-Id``,
#: ``MCP_SESSION_ID`` (the ``_`` before ``SESSION`` is no word boundary),
#: ``session%5Fid`` in a URL.
_SESSION_ID = rf"session{_DASH}?id"
#: Where a session id's name may start: after anything but a letter or digit,
#: or glued to a camelCase prefix (``mySessionId``, ``upstreamSessionId``),
#: which needs the capital ``S`` (``obsession_id`` is not one).
_NAME_START = r"(?:(?<![A-Za-z0-9])|(?<=[a-z0-9])(?-i:(?=S)))"
#: The MCP header's own name, which marks its value even without a colon.
_MCP_HEADER = rf"mcp{_DASH}session{_DASH}?id"
#: A name that holds an MCP session id: a session id's name, or
#: ``mcp_session`` alone (``MCP_SESSION=abc``).
_SESSION_NAME = rf"(?:{_SESSION_ID}|mcp{_DASH}session)"
#: A value an earlier pattern already replaced, so a later one leaves it be.
_DONE = re.escape(REDACTED)
#: A flag whose value is a session id (``--session-id abc``).
_SESSION_FLAG_RE = re.compile(rf"(?i)^--?(?:mcp[-_])?{_SESSION_ID}$")
#: A map key that holds a session id, at any depth but the hook's own
#: ``session_id`` field at the top.
_SESSION_KEY_RE = re.compile(
    rf"(?i)^(?:[A-Za-z0-9]*[-_]|[A-Za-z0-9]*[a-z0-9](?-i:(?=S)))?{_SESSION_ID}$"
)
#: An argv item that is the MCP header's name alone (``curl -H
#: Mcp-Session-Id abc123``): the next item is its value when it holds a digit.
_HEADER_WORD_RE = re.compile(rf"(?i)^['\"]?(?:x[-_])?{_MCP_HEADER}['\"]?:?$")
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
    # in a URL, ``MCP_SESSION_ID=`` in the environment, ``"sessionId":`` in
    # JSON): whoever holds it can speak in that session.  The header's value
    # runs on over spaces (``abc 123`` is not half kept) until a flag, a path
    # or a URL; written with a space and no colon, the header still counts
    # when what follows holds a digit, as an id does and a word does not.
    (
        re.compile(
            rf"(?i)((?<![A-Za-z0-9]){_MCP_HEADER}[\"']?\s*:\s*)"
            r"(?:\"[^\"]*\"|'[^']*'|[^\s\"']+(?:[ \t]+(?![-/]|\w+://)[^\s\"']+)*)"
        ),
        rf"\1{REDACTED}",
    ),
    (
        re.compile(
            rf"(?i)((?<![A-Za-z0-9]){_MCP_HEADER}[ \t]+)"
            rf"(?![:=\s])(?=[^\s\"']*\d)(?!{_DONE})"
            r"(?:\"[^\"]*\"|'[^']*'|[^\s&,;\"']+)"
        ),
        rf"\1{REDACTED}",
    ),
    (
        re.compile(
            rf"(?i)({_NAME_START}{_SESSION_NAME}[\"']?\s*{_JOIN}\s*)(?!{_DONE})"
            r"(?:\"[^\"]*\"|'[^']*'|[^\s&,;\"']+)"
        ),
        rf"\1{REDACTED}",
    ),
    # A quoted name and a quoted value as two arguments of a call:
    # ``SetEnvironmentVariable("MCP_SESSION_ID", "abc")`` or a header pair
    # ``("Mcp-Session-Id", "abc")``.
    (
        re.compile(
            rf"(?i)([\"'][\w-]*{_NAME_START}{_SESSION_ID}[\"']\s*,\s*)(?!{_DONE})"
            r"(?:\"[^\"]*\"|'[^']*')"
        ),
        rf"\1{REDACTED}",
    ),
)
#: An XML or HTML element named like a secret (``<password>x</password>``,
#: ``<api_key type="t">x``): its text up to the next tag.  Attributes are
#: ``name="value"`` pairs, so ``cat <password.txt >out`` is no element.
_ELEMENT_RE = re.compile(
    rf"(?i)(<[\w:-]*?(?:{_NAMES}|{_NAME_START}{_SESSION_NAME})[\w:-]*+"
    r"""(?:\s+[\w:.-]+\s*=\s*(?:"[^"<>]*"|'[^'<>]*'))*>\s*)[^<\s][^<]*"""
)
#: A ``value`` attribute after a ``key`` or ``name`` attribute that names a
#: secret: .NET ``<add key="ApiKey" value="x"/>`` and the like.
_ATTRIBUTE_ENTRY_RE = re.compile(
    rf"""(?i)((?<![\w-])(?:key|name)\s*=\s*(["'])[^"'<>]*?(?:{_NAMES})[^"'<>]*\2"""
    r"""\s+value\s*=\s*)(?:"[^"]*"|'[^']*')"""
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
    if not flag.startswith("-") or "=" in flag:
        return False
    return bool(_KEY_RE.search(flag) or _SESSION_FLAG_RE.match(flag))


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
    text = _ATTRIBUTE_ENTRY_RE.sub(rf"\1{REDACTED}", text)
    text = _ASSIGNMENT_RE.sub(rf"\1{REDACTED}", text)
    text = _ELEMENT_RE.sub(rf"\1{REDACTED}", text)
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
        secret_next = (
            _names_secret(arg)
            or arg in secret_flags
            or (
                bool(_HEADER_WORD_RE.match(arg))
                and index + 1 < len(argv)
                and any(char.isdigit() for char in argv[index + 1])
            )
        )
    return out


def _secret_key(key: str, depth: int) -> bool:
    """True for a map key whose value is a secret.

    A session id's key counts too (a nested ``Mcp-Session-Id`` header), except
    ``session_id`` at the top, where the gate keeps the host's session id.
    """
    if _KEY_RE.search(key):
        return True
    return bool(_SESSION_KEY_RE.match(key)) and not (depth == 0 and key == "session_id")


def _secret_pair(items: Sequence[Any], depth: int) -> bool:
    """True for a ``[name, value]`` pair whose name marks a secret.

    Headers are often a list of pairs (``[["Mcp-Session-Id", "abc"]]``); the
    name is a value there, not a key, so the key rule never sees it.
    """
    if len(items) != 2 or not isinstance(items[0], str):
        return False
    return _secret_key(items[0], depth + 1)


#: Fields that name an entry in a list of name and value objects: HAR and
#: HTTP client headers (``{"name": "X-Api-Key", "value": "..."}``), Postman
#: (``"key"``), container environments (``{"name": "API_TOKEN", ...}``) and
#: form fields and settings lists (``"field"``, ``"id"``, ``"label"``).
_ENTRY_NAMES = frozenset({"name", "key", "header", "field", "id", "label"})
#: Fields that hold that entry's value.
_ENTRY_VALUES = frozenset({"value", "values", "val", "data"})


def _secret_entry(entry: Mapping[Any, Any], depth: int) -> bool:
    """True for a ``{"name": ..., "value": ...}`` entry whose name marks a secret.

    The name is a value there, not a key, so the key rule never sees it.
    """
    fields = {str(key).lower(): item for key, item in entry.items()}
    if not _ENTRY_VALUES & fields.keys():
        return False
    return any(
        isinstance(fields.get(field), str) and _secret_key(fields[field], depth + 1)
        for field in _ENTRY_NAMES
    )


def redact_value(value: Any, depth: int = 0, *, secret: bool = False) -> Any:
    """Redact a structured tool input (nested maps and lists).

    Everything below a secret-named key is replaced, however it is nested.
    """
    if isinstance(value, Mapping | list | tuple):
        if depth >= MAX_DEPTH:
            return _ELLIPSIS
        if isinstance(value, Mapping):
            entry = _secret_entry(value, depth)
            return {
                str(key)[:MAX_TEXT]: redact_value(
                    item,
                    depth + 1,
                    secret=secret
                    or _secret_key(str(key), depth)
                    or (entry and str(key).lower() in _ENTRY_VALUES),
                )
                for key, item in list(value.items())[:MAX_ITEMS]
            }
        items = value[:MAX_ITEMS]
        if _secret_pair(items, depth):
            return [redact_value(items[0], depth + 1), REDACTED]
        return [redact_value(item, depth + 1, secret=secret) for item in items]
    if secret:
        return REDACTED
    if isinstance(value, bool | int | float) or value is None:
        return value
    return redact_text(str(value))
