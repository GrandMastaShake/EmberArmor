"""Path normalisation and pattern matching for the constraint ledger.

Every path is brought to one textual form before any rule sees it: forward
slashes, an upper-case drive letter, no ``.``/``..`` segments, no trailing
slash except on a root (``/`` or ``C:/``).  The *flavour* (Windows or POSIX)
is a parameter, never read from the running interpreter, so both behaviours
can be tested on any machine.  Nothing here touches the filesystem.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import lru_cache

from ember_armor.ledger.shell.core import UNKNOWN_DIR

__all__ = [
    "NO_PATH",
    "PATH_VARIABLES",
    "UNKNOWN_DIR",
    "Lookup",
    "PathFact",
    "expand_variables",
    "is_under",
    "matches_glob",
    "may_match",
    "normalize",
    "resolve_pattern",
    "tree_reaches",
]

_DRIVE_RE = re.compile(r"([A-Za-z]):(.*)", re.DOTALL)
_MSYS_RE = re.compile(r"/([A-Za-z])(/.*)?", re.DOTALL)
_UNC_RE = re.compile(r"//([^/]+)/([^/]+)(/.*)?", re.DOTALL)
#: ``//c/Users``: the MSYS drive form with its slash doubled, not a host ``c``.
_MSYS_DOUBLED_RE = re.compile(r"//([A-Za-z])(/.*)?", re.DOTALL)
_DEVICE_RE = re.compile(r"//[?.]/(UNC/)?", re.IGNORECASE)
_LOCAL_SHARE_RE = re.compile(
    r"//(?:localhost|127\.0\.0\.1)/([A-Za-z])\$(/.*)?", re.IGNORECASE | re.DOTALL
)
_MOUNT_RE = re.compile(r"/(?:mnt|cygdrive)/([A-Za-z])(/.*)?", re.DOTALL)
_VAR_RE = re.compile(
    r"\$\{env:(\w+)\}|\$env:(\w+)|%(\w+)%|\$\{(\w+)\}|\$(\w+)", re.IGNORECASE
)
#: A path segment that still holds a variable or a substitution.
_OPEN_RE = re.compile(r"[$`]|%\w+%")
_WILD_ROOT_RE = re.compile(r"(\*\*|[?*]:)")
_CLASS_RE = re.compile(r"\[[^\]]*\]")
#: Characters that mean something to ``re`` inside a class and nothing to a
#: glob (the backslash first: the others are escaped with one).
_CLASS_SPECIAL = ("\\", "[", "&", "|", "~")
_WILDCARDS = frozenset("*?[")
_MAX_EXPANSIONS = 4
#: Stands in for a rule pattern that names an unset variable: no path has it.
NO_PATH = "\x00"

#: ``lookup(name)`` gives the value of a shell variable, or ``None``.
Lookup = Callable[[str], str | None]


@dataclass(frozen=True)
class PathFact:
    """One path a call touches: ``op`` is ``read``, ``write`` or ``delete``.

    ``cwd`` is the directory in effect where a shell command touches the
    path: empty for the working directory of the call, :data:`UNKNOWN_DIR`
    when it cannot be known.  ``source`` is the index of that command among
    the commands of the call (``-1`` for a file tool).  Neither is part of
    the fact's identity.
    """

    path: str
    op: str
    recursive: bool = False
    cwd: str = field(default="", compare=False)
    source: int = field(default=-1, compare=False)


#: Environment variables that may be expanded inside a path.
PATH_VARIABLES = (
    "HOME",
    "USERPROFILE",
    "TEMP",
    "TMP",
    "TMPDIR",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "SYSTEMROOT",
    "WINDIR",
    "HOMEDRIVE",
    "HOMEPATH",
    "EMBER_HOME",
)


def expand_variables(
    text: str, variables: Mapping[str, str], lookup: Lookup | None = None
) -> str:
    """Replace ``$NAME``, ``${NAME}``, ``$env:NAME`` and ``%NAME%``.

    ``$env:NAME`` and ``%NAME%`` are environment variables: they are looked
    up in *variables* in upper case.  A plain ``$NAME`` is a shell variable:
    *lookup* resolves it when given (case rules are the shell's), otherwise
    it is read from *variables* too.  A value may itself hold references;
    they are expanded as well, a bounded number of times.  Anything unknown
    is left exactly as written.
    """

    def substitute(match: re.Match[str]) -> str:
        name = next(g for g in match.groups() if g)
        plain = match.group(4) or match.group(5)
        if plain and lookup is not None:
            value = lookup(plain)
        else:
            value = variables.get(name.upper())
        return match.group(0) if value is None else value

    if not variables and lookup is None:
        return text
    for _ in range(_MAX_EXPANSIONS):
        expanded = _VAR_RE.sub(substitute, text)
        if expanded == text:
            break
        text = expanded
    return text


def _split_root(text: str, windows: bool) -> tuple[str | None, str]:
    """Return ``(root, rest)``; ``root`` is ``None`` for a relative path."""
    if windows:
        if match := _DEVICE_RE.match(text):
            # ``\\?\C:\x`` is ``C:\x``; ``\\?\UNC\host\share`` is ``\\host\share``.
            text = ("//" if match.group(1) else "") + text[match.end() :]
        local = (
            _LOCAL_SHARE_RE.fullmatch(text)
            or _MOUNT_RE.fullmatch(text)
            or _MSYS_DOUBLED_RE.fullmatch(text)
        )
        if local:
            return f"{local.group(1).upper()}:/", local.group(2) or ""
        if match := _DRIVE_RE.fullmatch(text):
            return f"{match.group(1).upper()}:/", match.group(2)
        if match := _UNC_RE.fullmatch(text):
            return f"//{match.group(1)}/{match.group(2)}/", match.group(3) or ""
        if match := _MSYS_RE.fullmatch(text):
            return f"{match.group(1).upper()}:/", match.group(2) or ""
    if text.startswith("/"):
        return "/", text
    return None, text


_DEFAULT_STREAM_RE = re.compile(
    r"(?:::\$DATA|::\$INDEX_ALLOCATION|:\$I30:\$INDEX_ALLOCATION)$", re.IGNORECASE
)


def _win32_segment(segment: str) -> str:
    """Return the name Windows opens for one path segment.

    Win32 drops trailing dots and spaces from each name, and ``name::$DATA``
    is the file's own default data stream, so ``settings.json.`` and
    ``settings.json::$DATA`` open ``settings.json``.  A directory's index
    (``dir::$INDEX_ALLOCATION``, ``dir:$I30:$INDEX_ALLOCATION``) is the
    directory itself.  A segment made only of
    dots and spaces (``.``, ``..``, ``...``) is left as written, so ``..``
    keeps its meaning.  A named stream (``name:other:$DATA``) is a different
    stream, not the file's content, and is left alone.
    """
    if not segment.strip(". "):
        return segment
    stripped = segment
    while True:
        shorter = _DEFAULT_STREAM_RE.sub("", stripped.rstrip(". "))
        if shorter == stripped:
            break
        stripped = shorter
    return stripped or segment


def normalize(
    raw: str,
    cwd: str,
    *,
    windows: bool,
    home: str | None = None,
    variables: Mapping[str, str] | None = None,
    lookup: Lookup | None = None,
) -> str:
    """Resolve *raw* against *cwd* and return the normalised path.

    Parameters
    ----------
    raw:
        The path as written in the tool call (quotes already removed).
    cwd:
        Working directory of the call.  It is normalised the same way.
    windows:
        Path flavour.  On Windows backslashes are separators, drive letters
        are upper-cased, the MSYS form ``/c/Users`` means ``C:/Users``, and
        so do ``/mnt/c/Users``, ``\\\\?\\C:\\Users`` and ``\\\\localhost\\C$\\Users``.
        Each name loses its trailing dots and spaces and a ``::$DATA`` or
        ``::$INDEX_ALLOCATION`` suffix, as Win32 and NTFS do when they open it.
    home:
        Home directory used for ``~``; ``None`` leaves ``~`` untouched.
    variables:
        Upper-case variable names to values, expanded before resolution.
    lookup:
        Resolver for plain ``$NAME`` shell variables (see
        :func:`expand_variables`).
    """
    text = expand_variables(raw.strip(), variables or {}, lookup)
    if windows:
        text = text.replace("\\", "/")
    if home and (text == "~" or text.startswith("~/")):
        text = home.rstrip("/\\") + text[1:]
        if windows:
            text = text.replace("\\", "/")
    root, rest = _split_root(text, windows)
    if root is None:
        base = cwd.replace("\\", "/") if windows else cwd
        root, base_rest = _split_root(base, windows)
        if root is None:
            root = "/"
        rest = f"{base_rest}/{rest}"
    segments: list[str] = []
    for segment in rest.split("/"):
        if windows:
            segment = _win32_segment(segment)
        if segment in ("", "."):
            continue
        if segment == "..":
            # What lies above a segment that was not resolved is not known:
            # ``$DIR/..`` stays as written, it is not the directory before it.
            if segments and (segments[-1] == ".." or _OPEN_RE.search(segments[-1])):
                segments.append(segment)
            elif segments:
                segments.pop()
            continue
        segments.append(segment)
    return root + "/".join(segments)


def resolve_pattern(
    pattern: str,
    base: str,
    *,
    windows: bool,
    home: str | None = None,
    variables: Mapping[str, str] | None = None,
    bare_anywhere: bool = False,
) -> str:
    """Normalise a rule's path pattern, keeping its wildcards.

    A pattern starting with ``**``, ``?:`` or ``*:`` is already absolute.
    With *bare_anywhere*, a pattern without any separator (``*.pem``) matches
    that name in any directory.  Everything else is resolved like a path,
    relative patterns against *base*.  A pattern whose variable is not set
    (``$TMPDIR`` on Windows) resolves to :data:`NO_PATH` and matches nothing.
    """
    if variables is not None and _VAR_RE.search(expand_variables(pattern, variables)):
        return NO_PATH
    text = pattern.replace("\\", "/") if windows else pattern
    if bare_anywhere and "/" not in text and not text.startswith(("~", "$", "%")):
        return f"**/{text}"
    if _WILD_ROOT_RE.match(text):
        return text if text.endswith(":/") else text.rstrip("/")
    return normalize(pattern, base, windows=windows, home=home, variables=variables)


def _class(body: str) -> str | None:
    """The regular expression for ``[body]`` of a glob, if it is a class.

    ``None`` for a body that is none (a range that runs backwards, ``[!]``):
    the bracket is then literal text, as a bracket that is never closed is.
    A pattern from a ledger must not be able to make the matcher raise.
    """
    negated = body.startswith("!")
    inner = body[1:] if negated else body
    for special in _CLASS_SPECIAL:
        inner = inner.replace(special, "\\" + special)
    group = f"[{'^' if negated else ''}{inner}]"
    try:
        re.compile(group)
    except re.error:
        return None
    return group


#: Characters an 8.3 short name may hold as they are; others become ``_``.
_SHORT_CHARS = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'()-@^_`{}~")
#: ``[Xx]``: a class that holds one letter in two cases.
_ONE_LETTER_RE = re.compile(r"\[([A-Za-z])([A-Za-z])\]")
#: Digits a short name's ``~N`` tail may have: ``CLAUDE~1`` to ``C~999999``.
_SHORT_TAIL = range(1, 7)


def _short_text(text: str) -> str:
    """*text* as it goes into an 8.3 short name: upper case, no spaces or dots."""
    kept = (char for char in text.upper() if char not in " .")
    return "".join(char if char in _SHORT_CHARS else "_" for char in kept)


def _short_stem(base: str, *, exact: bool) -> str:
    """Regular expression for the part of a short name before its extension.

    With *exact*, *base* is the whole name: Windows keeps up to six of its
    characters and adds ``~1`` (fewer when the number is longer), or keeps two
    and adds four hex digits of a hash (``CL1A2B~1``).  Otherwise *base* only
    starts the name, and the characters after it are not known.
    """
    forms: dict[str, None] = {}
    for digits in _SHORT_TAIL:
        room = 7 - digits
        tail = f"~[0-9]{{{digits}}}"
        if exact or len(base) >= room:
            forms[re.escape(base[:room]) + tail] = None
        elif base:
            forms[f"{re.escape(base)}[^/.]{{0,{room - len(base)}}}{tail}"] = None
        else:
            forms[f"[^/.]{{1,{room}}}{tail}"] = None
    if base:
        lead = re.escape(base[:2])
        if not exact and len(base) < 2:
            lead += "[^/.]"
        forms[f"{lead}[0-9A-F]{{4}}~[0-9]"] = None
    return "(?:" + "|".join(forms) + ")"


def _one_letter(match: re.Match[str]) -> str:
    upper, lower = match.groups()
    return upper if upper.lower() == lower.lower() else match.group(0)


def _short_alias(segment: str) -> str | None:
    """Regular expression for the 8.3 short names of a pattern segment.

    Windows gives a long name a short one (``.claude`` is ``CLAUDE~1``,
    ``managed-settings.json`` is ``MANAGE~1.JSO``), and a path written with
    it opens the same file.  ``None`` when the segment is not a name (a
    drive, ``**``) or says too little of one to know its short form.
    """
    # ``[Cc][Ll]`` is one letter in either case, which says it as plainly.
    segment = _ONE_LETTER_RE.sub(_one_letter, segment)
    if (
        not segment
        or "**" in segment
        or ":" in segment
        or NO_PATH in segment
        or segment in (".", "..")
    ):
        return None
    name = segment.lstrip(". ")
    if not name:
        return None
    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    if not _WILDCARDS.intersection(name):
        base = _short_text(stem)
        if not base:
            return None
        extension = _short_text(ext)[:3]
        return _short_stem(base, exact=True) + (
            r"\." + re.escape(extension) if extension else ""
        )
    if ext and not _WILDCARDS.intersection(ext):
        cut = next(i for i, char in enumerate(stem) if char in _WILDCARDS)
        extension = _short_text(ext)[:3]
        if not extension:
            return None
        return (
            _short_stem(_short_text(stem[:cut]), exact=False)
            + r"\."
            + re.escape(extension)
        )
    cut = next(i for i, char in enumerate(name) if char in _WILDCARDS)
    prefix = _short_text(name[:cut])
    if not prefix:
        return None
    return _short_stem(prefix, exact=False) + r"(?:\.[^/.]{1,3})?"


def _glob_body(pattern: str, short: bool) -> str:
    """The regular expression for a glob, without anchors or a tail."""
    out: list[str] = []
    i, n = 0, len(pattern)
    # The host and share of a UNC root are not names a short name stands for.
    named_from = 0
    if short and pattern.startswith("//"):
        named_from = pattern.find("/", pattern.find("/", 2) + 1) + 1 or n
    while i < n:
        char = pattern[i]
        if short and i >= named_from and (i == 0 or pattern[i - 1] == "/"):
            end = pattern.find("/", i)
            end = n if end == -1 else end
            segment = pattern[i:end]
            alias = _short_alias(segment)
            if alias is not None:
                out.append(f"(?:{_glob_body(segment, False)}|{alias})")
                i = end
                continue
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif char == "*":
            out.append("[^/]*")
            i += 1
        elif char == "?":
            out.append("[^/]")
            i += 1
        elif (
            char == "["
            and (close := pattern.find("]", i + 2)) != -1
            and (group := _class(pattern[i + 1 : close])) is not None
        ):
            out.append(group)
            i = close + 1
        else:
            out.append(re.escape(char))
            i += 1
    return "".join(out)


@lru_cache(maxsize=1024)
def _glob_regex(
    pattern: str, windows: bool, under: bool, short: bool = False
) -> re.Pattern[str]:
    if under:
        pattern = pattern.rstrip("/")
    body = _glob_body(pattern, short and windows)
    if under:
        body += "(?:/.*)?"
    return re.compile(body, re.IGNORECASE | re.DOTALL if windows else re.DOTALL)


def matches_glob(
    path: str, pattern: str, *, windows: bool, short_names: bool = False
) -> bool:
    """True when the whole normalised *path* matches the resolved *pattern*.

    ``**`` crosses directory separators; ``*`` and ``?`` do not.  Matching is
    case-insensitive for the Windows flavour.  With *short_names* (Windows
    only), a name of the path may also be an 8.3 short name of the name the
    pattern gives: ``CLAUDE~1/settings.json`` for ``.claude/settings.json``.
    Which long name a short one stands for is known only on the disk, so
    this is a may-match: use it where matching more is the stricter answer.
    """
    regex = _glob_regex(pattern, windows, False, short_names)
    return regex.fullmatch(path) is not None


def _abbreviates(operand: str, pattern: str) -> bool:
    """True when the wildcarded *operand* abbreviates a name *pattern* describes.

    Some file name must fit both, and the operand's own literal text must
    fall on literal text of the pattern: ``.env*`` and ``.env.*`` abbreviate
    ``.env.local``, ``id_*`` abbreviates ``id_rsa``.  ``readme*`` does not
    abbreviate ``*key*.pem``, although ``readme-key.pem`` would fit both: its
    text says nothing about keys.  A pattern that is only wildcards (every
    file of a directory) is abbreviated by any operand.
    """
    a, b = _CLASS_RE.sub("?", operand), _CLASS_RE.sub("?", pattern)
    anything = not b.strip("*?")
    seen: set[tuple[int, int]] = set()
    todo = [(0, 0)]
    while todo:
        i, j = todo.pop()
        if (i, j) in seen:
            continue
        seen.add((i, j))
        if i == len(a) and j == len(b):
            return True
        x, y = a[i : i + 1], b[j : j + 1]
        if x == "*":
            todo.append((i + 1, j))
            if y:
                todo.append((i, j + 1))
        elif y == "*":
            todo.append((i, j + 1))
            if x and (anything or x == "?"):
                todo.append((i + 1, j))
        elif x and y and (x == y or "?" in (x, y)):
            todo.append((i + 1, j + 1))
    return False


def may_match(
    path: str, pattern: str, *, windows: bool, short_names: bool = False
) -> bool:
    """True when *path* matches *pattern*, or may once a shell expands it.

    A shell operand can still hold wildcards (``cat .env*``).  When its last
    segment starts with literal text and holds a wildcard, the question is
    whether that segment abbreviates a name the pattern describes (see
    :func:`_abbreviates`).  A segment that is only an extension (``*.json``)
    or only wildcards is too unspecific to count.  The directory part matches
    as written.  *short_names* is passed on to :func:`matches_glob`.
    """
    if matches_glob(path, pattern, windows=windows, short_names=short_names):
        return True
    directory, _, name = path.rpartition("/")
    if not name or name[0] in _WILDCARDS or not _WILDCARDS.intersection(name):
        return False
    pattern_directory, _, pattern_name = pattern.rpartition("/")
    if not matches_glob(
        directory, pattern_directory, windows=windows, short_names=short_names
    ):
        return False
    if windows:
        name, pattern_name = name.lower(), pattern_name.lower()
    return _abbreviates(name, pattern_name)


def tree_reaches(
    directory: str, pattern: str, *, windows: bool, short_names: bool = False
) -> bool:
    """True when filling *directory* with unknown files may write a *pattern* file.

    An archive unpacked into a folder, or a repository cloned into it, can
    put any file anywhere below it.  That reaches a pattern when the folder
    lies inside the pattern's own folder (``unzip x.zip -d .claude/hooks``
    for ``**/.claude/hooks/**``, ``-d .claude`` for ``**/.claude/settings.json``),
    or when it is one of the folders on the way there (``git clone u .claude``
    for ``**/.claude/hooks/**``).  A pattern whose folder is only wildcards
    (``**/*.pem``) says nothing about where, so no folder reaches it: every
    unpacked archive would.  *short_names* is as for :func:`matches_glob`.
    """
    parent = pattern.rpartition("/")[0]
    if not parent.rpartition("/")[2].strip("*?"):
        return False
    if is_under(directory, parent, windows=windows, short_names=short_names):
        return True
    name = directory.rstrip("/").rpartition("/")[2]
    if not name:
        return False
    # The folder may be one of the pattern's own folders on the way down:
    # then everything after it can be made inside it.  The folder itself is
    # matched against the pattern up to that folder, not joined to the rest,
    # since the rest may hold wildcards or letter classes (``[Hh]ooks``).
    segments = parent.split("/")
    folder = directory.rstrip("/")
    for index, segment in enumerate(segments[:-1]):
        if not segment.strip("*?") or not matches_glob(
            name, segment, windows=windows, short_names=short_names
        ):
            continue
        prefix = "/".join(segments[: index + 1])
        if matches_glob(folder, prefix, windows=windows, short_names=short_names):
            return True
    return False


def is_under(
    path: str, directory: str, *, windows: bool, short_names: bool = False
) -> bool:
    """True when *path* is *directory* itself or anything inside it.

    *directory* is a resolved pattern and may contain wildcards, so
    ``**/node_modules`` covers every ``node_modules`` tree.  *short_names*
    is as for :func:`matches_glob`.
    """
    regex = _glob_regex(directory, windows, True, short_names)
    return regex.fullmatch(path) is not None
