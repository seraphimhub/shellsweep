"""Heuristic primitives used by the hunt scanner.

Everything here works on decoded text (errors replaced, never raising). The
scanner feeds one file at a time and collects the reasons a file looks wrong;
the scoring engine turns those reasons into a level.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from ..report.sanitize import sanitize_text

#: Superglobals and request helpers that carry attacker-controlled data in PHP.
USER_INPUT_SOURCES = (
    "$_GET",
    "$_POST",
    "$_REQUEST",
    "$_COOKIE",
    "$_FILES",
    "$_SERVER['HTTP_",
    '$_SERVER["HTTP_',
    # The rest of the request line is attacker-controlled too. A shell that
    # reads the raw query string or the rewritten URI is as exposed as one that
    # reads $_GET, and frameworks hand these to includes and redirects.
    "$_SERVER['QUERY_STRING']",
    '$_SERVER["QUERY_STRING"]',
    "$_SERVER['REQUEST_URI']",
    '$_SERVER["REQUEST_URI"]',
    "$_SERVER['PHP_SELF']",
    '$_SERVER["PHP_SELF"]',
    "$_SERVER['PATH_INFO']",
    '$_SERVER["PATH_INFO"]',
    "$HTTP_GET_VARS",
    "$HTTP_POST_VARS",
    "$HTTP_RAW_POST_DATA",
    "php://input",
)

#: Functions that execute code or a command. Input reaching one of these is the
#: strongest single indicator of a shell.
EXECUTION_SINKS = (
    "eval",
    # ``assert`` was in the rule files but not in this list, so an assigned
    # value reaching it (``$a = $_GET['x']; assert($a);``) scored nothing.
    "assert",
    "system",
    "exec",
    "passthru",
    "shell_exec",
    "proc_open",
    "popen",
    "pcntl_exec",
    "create_function",
    "call_user_func",
    "call_user_func_array",
)

#: Functions that read or write data without directly executing it. Input
#: reaching these is suspicious but routine in frameworks, so it scores far
#: lower than an execution sink.
FILE_SINKS = (
    "file_put_contents",
    "fwrite",
    "fputs",
    "include",
    "include_once",
    "require",
    "require_once",
    "unserialize",
    "extract",
    "parse_str",
    "putenv",
    "mail",
    "curl_exec",
    "fsockopen",
)

DANGEROUS_FUNCTIONS = EXECUTION_SINKS + FILE_SINKS

#: Functions whose presence is meaningful only when decoding or hiding code.
#: Common string helpers such as ``pack``, ``chr`` and ``urldecode`` are left
#: out: they appear in ordinary serialization and URL handling code far too
#: often to say anything about intent.
OBFUSCATION_FUNCTIONS = (
    "base64_decode",
    "gzinflate",
    "gzuncompress",
    "gzdecode",
    "str_rot13",
    "strrev",
    "convert_uuencode",
    "convert_uudecode",
    "hex2bin",
    "openssl_decrypt",
    "mcrypt_decrypt",
)

_RE_EXEC_SINK = re.compile(
    r"\b(" + "|".join(re.escape(fn) for fn in EXECUTION_SINKS) + r")\s*\(",
    re.IGNORECASE,
)
_RE_FILE_SINK = re.compile(
    r"\b(" + "|".join(re.escape(fn) for fn in FILE_SINKS) + r")\s*\(",
    re.IGNORECASE,
)
_RE_DANGEROUS_CALL = re.compile(
    r"\b(" + "|".join(re.escape(fn) for fn in DANGEROUS_FUNCTIONS) + r")\s*\(",
    re.IGNORECASE,
)
_RE_OBFUSCATION_CALL = re.compile(
    r"\b(" + "|".join(re.escape(fn) for fn in OBFUSCATION_FUNCTIONS) + r")\s*\(",
    re.IGNORECASE,
)
#: ``getenv('EDITOR')`` and ``getenv('HOME')`` read the server's environment,
#: which the visitor does not control. A header lookup such as
#: ``getenv('HTTP_X_CMD')`` carries request data, so only that form is a source.
#: A bare ``getenv()`` reads the process configuration and is not request input;
#: matching every call made a site's own configuration reads look like input.
_RE_INPUT = re.compile(
    # ``getenv()`` with no name returns the whole environment, including the
    # variables the process was started with. Only the HTTP_ names are request
    # data; a bare call is how CLI tools read their own configuration.
    "|".join(re.escape(src) for src in USER_INPUT_SOURCES) + r"|getenv\s*\(\s*['\"]HTTP_",
    re.IGNORECASE,
)

#: Wrappers that make a value safe for the sink it feeds. ``intval`` returns an
#: integer, ``escapeshellarg`` quotes for the shell, and a hash is hex, so none
#: of them can carry a command. ``basename`` does the same job for a file path:
#: it cannot climb out of its directory or name a remote URL.
SAFE_FOR_EXECUTION = frozenset(
    {
        "intval",
        "floatval",
        "boolval",
        "abs",
        "count",
        "strlen",
        "escapeshellarg",
        "escapeshellcmd",
        "md5",
        "sha1",
        "hash",
        "password_hash",
        "crc32",
        "bin2hex",
        "uniqid",
        "random_int",
        "wp_unique_filename",
    }
)

SAFE_FOR_FILE = frozenset(
    {
        "intval",
        "floatval",
        "boolval",
        "abs",
        "count",
        "strlen",
        "md5",
        "sha1",
        "hash",
        "crc32",
        "bin2hex",
        "basename",
        "sanitize_file_name",
        "sanitize_key",
        "wp_unique_filename",
    }
)

_RE_WRAPPER_BEFORE_INPUT = re.compile(r"([A-Za-z_]\w*)\s*\(\s*$")
_RE_CAST_BEFORE_INPUT = re.compile(
    r"\(\s*(?:int|integer|float|double|bool)\s*\)\s*$", re.IGNORECASE
)
_RE_VALIDATING_FILTER = re.compile(r"FILTER_(?:VALIDATE|SANITIZE)_[A-Z_]+")

# A single long contiguous run of characters with no whitespace: typical of a
# packed or encoded payload blob sitting in a source file.
_RE_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{40,}")


def is_data_uri_payload(text: str, start: int) -> bool:
    """Return True when the long token at ``start`` is a data-URI payload.

    ``url(data:image/png;base64,...)`` in a stylesheet, or an inline SVG logo
    in a page, is an asset. Its bytes are high entropy by nature and it cannot
    execute, so it is not a hidden payload.
    """
    return text[max(0, start - 7) : start].lower().endswith("base64,")


# chr(104).chr(101)... and "\x68\x65\x6c\x6c\x6f" style payloads.
_RE_CHR_CHAIN = re.compile(r"(?:chr\s*\(\s*\d+\s*\)\s*[.·]?\s*){4,}", re.IGNORECASE)
_RE_HEX_ESCAPES = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")

# $$var / ${$var}: variable variables hide the real name of the callee.
_RE_VARIABLE_VARIABLE = re.compile(r"\$\$[A-Za-z_\x80-\xff]|\$\{\s*\$")

#: A PHP open tag. PHP code carries one whatever the file is named, while a
#: minified JavaScript bundle never does. The PHP-shaped heuristics are gated
#: on this: ``$$t`` in a bundle is a minifier's name, not a variable variable,
#: and a long minified line is not a payload blob.
_RE_PHP_OPEN = re.compile(r"<\?(?:php|=|\s)", re.IGNORECASE)

# Concatenation of many encoded fragments, a common way to dodge signatures.
_RE_CONCAT_BLOB = re.compile(r"(?:['\"][A-Za-z0-9+/=]{8,}['\"]\s*\.\s*){4,}")

# Keep this twin of the YAML php.eval rule in step with it: a quoted first
# argument is a fixed string a test or a fixture evaluates on purpose, not a
# runtime payload. Without the lookahead the heuristic reintroduced the very
# false positive the rule had just excluded.
_RE_EVAL_LIKE = re.compile(
    r"(?<!->)(?<!::)(?<!function )\b(?:eval|assert|create_function)\s*\(\s*(?![\"''<])(?!\))",
    re.IGNORECASE,
)
_RE_GOBAL_REQ = re.compile(r"\b(?:include|require)(?:_once)?\s*\(?\s*\$", re.IGNORECASE)

#: A PHP open tag that begins a line. No media or archive format has a comment
#: syntax that would quote one, so a line-leading tag in such a file is source,
#: not documentation.
_RE_PHP_TAG_LINE_START = re.compile(r"(?m)^[ \t]*<\?(?:php\b|=|\s)")

#: eval() fed by a decoder: a payload rather than a stray tag in a document.
_RE_EVAL_DECODED = re.compile(
    r"\b(?:eval|assert|create_function)\s*\(\s*"
    r"(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|urldecode)\s*\(",
    re.IGNORECASE,
)


def looks_like_php(text: str) -> bool:
    """Return True when ``text`` contains a PHP open tag."""
    return _RE_PHP_OPEN.search(text) is not None


def detect_embedded_php(text: str, suffix: str = "") -> list[Signal]:
    """Flag PHP source inside a file whose extension claims a media format.

    The scanner reads media and archive files as bytes rather than as source,
    so no content rule runs over them; this is the one content check that does.
    The polyglot case - a valid image header followed by PHP - is reported
    separately and weighs more, because the header is proof the file was built
    to pass a format check. This covers the simpler evasion: a shell renamed
    ``avatar.jpg`` with no header at all, which every extension filter and MIME
    check lets through.

    An open tag on its own is not enough. The file must show one of the three
    shapes the ``shell.php_in_static_file`` rule looks for - a tag that starts a
    line, a request superglobal, or ``eval`` of a decoded payload - because an
    archive can carry the bytes of a tag inside a legitimate document.
    """
    if not looks_like_php(text):
        return []
    if not (
        _RE_PHP_TAG_LINE_START.search(text)
        or _RE_INPUT.search(text)
        or _RE_EVAL_DECODED.search(text)
    ):
        return []

    lowered = text.lower()
    index = lowered.find("<?php")
    if index < 0:
        index = lowered.find("<?=")
    line_no = text.count("\n", 0, index) + 1 if index >= 0 else 0
    shown = f"'.{suffix}'" if suffix else "a media extension"
    return [
        Signal(
            rule_id="heuristic.php_in_binary_file",
            description=f"PHP source inside a file named {shown}",
            weight=40,
            line=line_no,
            excerpt=excerpt_at(text, line_no) if line_no else "",
        )
    ]


def shannon_entropy(text: str) -> float:
    """Return Shannon entropy of ``text`` in bits per character.

    A printable English source file sits near 4.0-4.5; base64 or encrypted
    payloads run 5.5 and above.
    """
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def max_token_entropy(text: str, min_length: int = 40) -> tuple[float, str]:
    """Return the highest-entropy long token in ``text`` and the token itself.

    Only whitespace-free runs of at least ``min_length`` characters are
    considered, so ordinary sentences never register.
    """
    best = 0.0
    best_token = ""
    for match in _RE_LONG_TOKEN.finditer(text):
        token = match.group(0)
        if len(token) < min_length:
            continue
        score = shannon_entropy(token)
        if score > best:
            best = score
            best_token = token
    return best, best_token


@dataclass(frozen=True)
class Signal:
    """One heuristic hit: a rule-shaped reason with a line number.

    ``rule_id`` matches the ids in the YAML rule files, so a heuristic hit and
    a regex rule hit are reported and scored identically. ``source_line`` and
    ``source_excerpt`` are set when the evidence is a flow: they point at where
    the request data entered the file, while ``line`` and ``excerpt`` point at
    the call that consumes it.
    """

    rule_id: str
    description: str
    weight: int
    line: int = 0
    excerpt: str = ""
    source_line: int = 0
    source_excerpt: str = ""
    #: Set by an optional YARA rule's meta block; absent on built-in signals.
    author: str = ""
    reference: str = ""

    def as_dict(self) -> dict[str, object]:
        payload: dict[str, object] = {
            "rule_id": self.rule_id,
            "description": sanitize_text(self.description),
            "weight": self.weight,
            "line": self.line,
            # JSON and SARIF readers are not terminals, but a NUL or an ESC in
            # a saved report still breaks parsers and copy-paste. The original
            # byte count is kept next to the cleaned excerpt for reference.
            "excerpt": sanitize_text(self.excerpt),
            "excerpt_bytes": len(self.excerpt.encode("utf-8", errors="replace")),
        }
        if self.source_line:
            payload["source_line"] = self.source_line
            payload["source_excerpt"] = sanitize_text(self.source_excerpt)
        if self.author:
            payload["author"] = sanitize_text(self.author)
        if self.reference:
            payload["reference"] = sanitize_text(self.reference)
        return payload


def _line_of(text: str, offset: int) -> int:
    """Return the 1-based line number containing character ``offset``."""
    return text.count("\n", 0, offset) + 1


def _excerpt(line_text: str, limit: int = 160) -> str:
    stripped = line_text.strip()
    if len(stripped) <= limit:
        return stripped
    return stripped[: limit - 3] + "..."


def excerpt_at(text: str, line_no: int, limit: int = 160) -> str:
    """Return a trimmed excerpt of line ``line_no`` (1-based)."""
    lines = text.splitlines()
    if 1 <= line_no <= len(lines):
        return _excerpt(lines[line_no - 1], limit)
    return ""


#: A PHP comment, matched only outside a string literal. The string
#: alternatives come first so ``//`` inside ``'http://...'`` is left alone.
#: ``#[`` is excluded because PHP 8 attributes start with the same two
#: characters and are code, not a comment.
_RE_COMMENT_OR_STRING = re.compile(
    r"'(?:\\.|[^'\\])*'"
    r'|"(?:\\.|[^"\\])*"'
    r"|`(?:\\.|[^`\\])*`"
    r"|/\*.*?\*/"
    r"|//[^\n]*"
    r"|#(?!\[)[^\n]*",
    re.DOTALL,
)


def mask_php_comments(text: str) -> str:
    """Blank PHP comments while keeping every offset and line number.

    A shell signature quoted in a docblock is documentation, and a commented-out
    call is not executed, so neither should score. The comments are replaced by
    spaces rather than removed: the line numbers in the report and the excerpt
    offsets stay valid, and a multi-line block comment keeps its newlines.
    """
    if "//" not in text and "/*" not in text and "#" not in text:
        return text

    def blank(match: re.Match[str]) -> str:
        chunk = match.group(0)
        if chunk[0] in "'\"`":
            return chunk
        return re.sub(r"[^\n]", " ", chunk)

    return _RE_COMMENT_OR_STRING.sub(blank, text)


def _find_sink(line: str) -> tuple[str, str, int] | None:
    """Return ``(kind, function_name, offset)`` for the first sink on a line."""
    match = _RE_EXEC_SINK.search(line)
    if match:
        return "exec", match.group(1), match.start()
    match = _RE_FILE_SINK.search(line)
    if match:
        return "file", match.group(1), match.start()
    return None


def _input_is_sanitized(line: str, offset: int, kind: str) -> bool:
    """Return True when the input at ``offset`` is wrapped in a safe call.

    ``system(escapeshellarg($_GET['c']))`` cannot run a second command and
    ``include(basename($_GET['f']))`` cannot climb out of its directory, so a
    flow through those wrappers is not evidence. ``(int)`` casts are handled
    too. ``filter_var`` counts only with a validating or sanitizing filter,
    because ``FILTER_DEFAULT`` leaves the value unchanged.
    """
    prefix = line[:offset]
    if _RE_CAST_BEFORE_INPUT.search(prefix):
        return True

    wrapper = _RE_WRAPPER_BEFORE_INPUT.search(prefix)
    if wrapper is None:
        return False
    name = wrapper.group(1).lower()
    if name in (SAFE_FOR_EXECUTION if kind == "exec" else SAFE_FOR_FILE):
        return True
    if name == "filter_var":
        return _RE_VALIDATING_FILTER.search(line[offset:]) is not None
    return False


def _uses_variable(line: str, variable: str) -> bool:
    r"""Return True when ``line`` uses ``variable`` as a value.

    ``$c`` must not match ``$config``: the old pattern ``\$c\s*[^=]`` did, and
    that turned a variable assigned from the request into a false flow into any
    later sink that happened to mention a longer name with the same prefix.
    """
    for match in re.finditer(re.escape(variable) + r"(?![A-Za-z0-9_])", line):
        rest = line[match.end() :].lstrip()
        if rest.startswith("=") and not rest.startswith("=="):
            continue
        return True
    return False


def detect_taint_flow(text: str, window: int = 6) -> list[Signal]:
    """Find user input that reaches a dangerous call.

    Two passes over the file:

    1. Direct flow - input and a sink on the same line.
    2. Assigned flow - input is stored in a variable that a sink uses within
       ``window`` lines. This catches ``$cmd = $_GET['c']; system($cmd);``
       without a full parser.

    Input that passes through a sanitizing wrapper is skipped. ``intval``,
    ``escapeshellarg``, a hash, or a ``(int)`` cast produces a value that cannot
    carry a command, and reporting ``system(intval($_GET['id']))`` as a shell
    taught operators to ignore the report.

    Execution sinks carry most of the weight. A file or include sink is a much
    weaker signal: every framework reads a request parameter and passes it to
    ``include`` or ``file_put_contents`` somewhere. The distinction is what
    keeps a clean WordPress tree from scoring as a shell.

    This is deliberately shallow: it produces evidence, not a dataflow proof.
    """
    signals: list[Signal] = []
    # Neither pass can fire when the text names no input source or no sink, and
    # most templates name neither. One search over the file replaces a regex
    # over every line in exactly the case where the answer is known already.
    if _RE_INPUT.search(text) is None:
        return []
    if _RE_EXEC_SINK.search(text) is None and _RE_FILE_SINK.search(text) is None:
        return []
    lines = text.splitlines()
    # A direct flow has to reach HIGH by itself, the same as the YAML rule of the
    # same id; the two report one construct, so they must agree on its weight.
    # An assigned flow is weaker evidence (the value may be checked in between),
    # so it stays below the HIGH threshold on its own.
    weights = {"exec": (60, 35), "file": (12, 10)}

    for line_no, line in enumerate(lines, start=1):
        source = _RE_INPUT.search(line)
        if source is None:
            continue

        direct = _find_sink(line)
        # The sink name sits before its argument, so the input has to be inside
        # the open parentheses. Without this, ``system($fixed); $x = $_GET['a'];``
        # on one line read as a flow from the input into the earlier call.
        inside_call = False
        if direct is not None:
            opening = line[direct[2] : source.start()]
            inside_call = opening.count("(") > opening.count(")")

        if direct is not None and inside_call:
            kind, func, _ = direct
            if not _input_is_sanitized(line, source.start(), kind):
                signals.append(
                    Signal(
                        rule_id=(
                            # Same construct as the YAML rule of this name, so
                            # they share an id and one taint flow is never
                            # scored twice.
                            "php.input_to_sink" if kind == "exec" else "heuristic.input_to_file"
                        ),
                        description=f"user input flows directly into {func}()",
                        weight=weights[kind][0],
                        line=line_no,
                        excerpt=_excerpt(line),
                    )
                )
            # One finding per line is enough; more would just inflate the score.
            continue

        assignment = re.search(r"(\$[A-Za-z_]\w*)\s*=\s*[^;]*", line)
        if not assignment:
            continue
        variable = assignment.group(1)
        # Look ahead for that variable reaching a sink.
        for offset in range(1, window + 1):
            index = line_no - 1 + offset
            if index >= len(lines):
                break
            candidate = lines[index]
            if not _uses_variable(candidate, variable):
                continue
            indirect = _find_sink(candidate)
            if indirect is None:
                continue
            kind, func, _ = indirect
            if _input_is_sanitized(line, source.start(), kind):
                break
            signals.append(
                Signal(
                    rule_id=(
                        "heuristic.taint_flow" if kind == "exec" else "heuristic.taint_to_file"
                    ),
                    description=(
                        f"user input stored in {variable} reaches {func}() {offset} line(s) later"
                    ),
                    weight=weights[kind][1],
                    # Point at the call that consumes the value, not at the
                    # assignment: the sink is what makes the file dangerous,
                    # and a report that says "line 3" while quoting line 5 is
                    # hard to check by hand.
                    line=index + 1,
                    excerpt=_excerpt(candidate),
                    source_line=line_no,
                    source_excerpt=_excerpt(line),
                )
            )
            break

    return signals


#: Taint flow for the other server runtimes. The PHP heuristic keys off
#: superglobals; these do the same job for a JSP request object, an ASP
#: ``Request`` collection, and a CGI script reading its query string.
JSP_SUFFIXES = frozenset({"jsp", "jspx"})
ASP_SUFFIXES = frozenset({"asp", "aspx"})
CGI_SUFFIXES = frozenset({"cgi", "pl", "sh"})

_RE_JSP_SOURCE = re.compile(
    r"\brequest\s*\.\s*(?:getParameter|getHeader|getHeaders|getCookies|getInputStream)\s*\(",
    re.IGNORECASE,
)
_RE_JSP_SINK = re.compile(
    r"\b(?P<func>Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec|"
    r"Runtime\s*\.\s*exec|ProcessBuilder|ProcessImpl\s*\.\s*start|"
    r"ScriptEngine\w*\s*\.\s*eval)\s*\(",
    re.IGNORECASE,
)

_RE_ASP_SOURCE = re.compile(
    r"\bRequest\s*(?:\.\s*(?:Form|QueryString|Item|Params|Cookies)\s*\[|\[\s*['\"]|\s*\(\s*['\"])",
    re.IGNORECASE,
)
_RE_ASP_SINK = re.compile(
    r"\b(?P<func>System\s*\.\s*Diagnostics\s*\.\s*Process\s*\.\s*Start|"
    r"Process\s*\.\s*Start|CreateObject\s*\(\s*['\"]WScript\.Shell|eval|Execute|ExecuteGlobal)\s*\(",
    re.IGNORECASE,
)

_RE_CGI_SOURCE = re.compile(
    r"(?:\$QUERY_STRING\b|\$\{QUERY_STRING\}|\$ENV\s*\{|\$ENV\b|@ARGV\b|"
    r"\$(?:q|cgi)\s*->\s*param\s*\(|\bparam\s*\()",
    re.IGNORECASE,
)
_RE_CGI_SINK = re.compile(
    r"\b(?P<func>system|exec|eval|qx|popen|open)\b\s*\(?|`[^`\n]*`",
    re.IGNORECASE,
)

#: ``String c = ...`` / ``$cmd = ...`` / ``my $q = ...``: the leftmost plain
#: assignment on a line. The lookaround keeps ``==`` from counting as one.
_RE_ASSIGNMENT = re.compile(r"\b([A-Za-z_]\w*)\s*=(?!=)\s*")


def _variable_used(line: str, variable: str, prefix: str = "") -> bool:
    """Return True when ``line`` reads ``variable`` (not only assigns it)."""
    pattern = r"(?<![A-Za-z0-9_])" + re.escape(prefix + variable) + r"(?![A-Za-z0-9_])"
    for match in re.finditer(pattern, line):
        rest = line[match.end() :].lstrip()
        if rest.startswith("=") and not rest.startswith("=="):
            continue
        return True
    return False


def _web_taint_flow(
    text: str,
    *,
    source: re.Pattern[str],
    sink: re.Pattern[str],
    rule_id: str,
    prefix: str = "",
    window: int = 6,
    weight: int = 35,
) -> list[Signal]:
    """Track request data from ``source`` into ``sink`` across lines.

    The analysis is line-based and deliberately small, but it follows one
    intermediate variable: ``String c = request.getParameter("c"); String d =
    "/bin/sh -c " + c; exec(d);`` is one flow, not two unrelated calls. A flow
    counts only while the source is at most ``window`` lines above the sink.
    """
    if source.search(text) is None or sink.search(text) is None:
        return []

    signals: list[Signal] = []
    #: variable -> (source line, source line text)
    tainted: dict[str, tuple[int, str]] = {}

    for line_no, line in enumerate(text.splitlines(), start=1):
        sink_match = sink.search(line)
        source_match = source.search(line)
        tainted_here = [name for name in tainted if _variable_used(line, name, prefix)]

        if sink_match is not None:
            indirect = next(
                (name for name in tainted_here if line_no - tainted[name][0] <= window),
                None,
            )
            direct = source_match is not None and (
                not sink_match.groupdict().get("func")
                or source_match.start() > sink_match.start()
                or _inside_call(line, sink_match, source_match)
            )
            if indirect is not None:
                origin_line, origin_text = tainted[indirect]
                signals.append(
                    Signal(
                        rule_id=rule_id,
                        description=(
                            f"request data stored in {indirect} reaches "
                            f"{_call_name(sink_match)}() {line_no - origin_line} line(s) later"
                        ),
                        weight=weight,
                        line=line_no,
                        excerpt=_excerpt(line),
                        source_line=origin_line,
                        source_excerpt=_excerpt(origin_text),
                    )
                )
            elif direct:
                signals.append(
                    Signal(
                        rule_id=rule_id,
                        description=(
                            f"request data flows directly into {_call_name(sink_match)}()"
                        ),
                        weight=weight,
                        line=line_no,
                        excerpt=_excerpt(line),
                        source_line=line_no,
                        source_excerpt=_excerpt(line),
                    )
                )

        assignment = _RE_ASSIGNMENT.search(line)
        if assignment is None:
            continue
        variable = assignment.group(1)
        if variable in {"if", "while", "for", "return", "new"}:
            continue
        if source_match is not None and source_match.start() >= assignment.end():
            tainted[variable] = (line_no, line)
        elif tainted_here:
            origin = tainted[tainted_here[0]]
            if line_no - origin[0] <= window:
                tainted[variable] = origin

    return signals


def _inside_call(line: str, sink_match: re.Match[str], source_match: re.Match[str]) -> bool:
    """Return True when the source sits inside the sink's argument list."""
    opening = line[sink_match.start() : source_match.start()]
    return opening.count("(") > opening.count(")")


def _call_name(match: re.Match[str]) -> str:
    """Return the sink function name, trimmed to its last component."""
    name = match.groupdict().get("func") or "command"
    name = re.sub(r"\s+", "", name)
    return name.replace("Runtime.getRuntime().", "")


def detect_jsp_taint_flow(text: str, window: int = 6) -> list[Signal]:
    """Find a JSP request parameter that reaches a process call."""
    return _web_taint_flow(
        text,
        source=_RE_JSP_SOURCE,
        sink=_RE_JSP_SINK,
        rule_id="heuristic.jsp_taint_flow",
        window=window,
    )


def detect_asp_taint_flow(text: str, window: int = 6) -> list[Signal]:
    """Find an ASP or ASPX request value that reaches process execution."""
    return _web_taint_flow(
        text,
        source=_RE_ASP_SOURCE,
        sink=_RE_ASP_SINK,
        rule_id="heuristic.asp_taint_flow",
        window=window,
    )


def detect_cgi_taint_flow(text: str, window: int = 6) -> list[Signal]:
    """Find a CGI or shell script that hands request data to a command."""
    return _web_taint_flow(
        text,
        source=_RE_CGI_SOURCE,
        sink=_RE_CGI_SINK,
        rule_id="heuristic.cgi_taint_flow",
        prefix="$",
        window=window,
    )


def detect_obfuscation(text: str) -> list[Signal]:
    """Find encoding, packing, and name-hiding constructs."""
    signals: list[Signal] = []

    def add(
        rule_id: str, description: str, weight: int, match: re.Match[str], text_ref: str
    ) -> None:
        line_no = _line_of(text_ref, match.start())
        signals.append(
            Signal(
                rule_id=rule_id,
                description=description,
                weight=weight,
                line=line_no,
                excerpt=excerpt_at(text_ref, line_no),
            )
        )

    # These ids are the ids of the YAML rule describing the same construct, and
    # they are shared on purpose: the scoring engine keeps the heaviest entry
    # per id, so a file holding one hex-escape run cannot collect a rule weight
    # and a heuristic weight for it. The patterns below are looser than the YAML
    # ones, so whichever side sees the construct carries the file.
    checks = (
        (_RE_EVAL_LIKE, "php.eval", "eval-like call on a string literal", 20),
        (_RE_CHR_CHAIN, "php.obfuscation.hex_blob", "chr() chain builds a payload", 25),
        (_RE_HEX_ESCAPES, "php.obfuscation.hex_blob", "long run of \\x hex escapes", 12),
        (
            _RE_VARIABLE_VARIABLE,
            "php.obfuscation.variable_variable",
            "variable variable hides a name",
            10,
        ),
        (_RE_CONCAT_BLOB, "heuristic.concat_blob", "concatenated encoded fragments", 15),
    )
    for pattern, rule_id, description, weight in checks:
        match = pattern.search(text)
        if match:
            add(rule_id, description, weight, match, text)

    # Two or more distinct decoder calls in one file is itself a signal: no
    # legitimate template decodes base64, inflates a gzip stream, and rotates
    # strings all in the same place.
    decoders = {m.group(1).lower() for m in _RE_OBFUSCATION_CALL.finditer(text)}
    if len(decoders) >= 2:
        first = _RE_OBFUSCATION_CALL.search(text)
        signals.append(
            Signal(
                rule_id="heuristic.decoder_stack",
                description="multiple decoder functions chained: " + ", ".join(sorted(decoders)),
                weight=10,
                line=_line_of(text, first.start()) if first else 0,
                excerpt=excerpt_at(text, _line_of(text, first.start())) if first else "",
            )
        )

    include_match = _RE_GOBAL_REQ.search(text)
    if include_match is not None:
        add(
            "heuristic.dynamic_include",
            "include/require of a variable path",
            8,
            include_match,
            text,
        )

    return signals


def detect_high_entropy(text: str, threshold: float = 5.4, min_length: int = 120) -> list[Signal]:
    """Flag a long, high-entropy token - the signature of an embedded blob.

    The payload of a data URI is skipped: a stylesheet or a page that carries
    an inline image is an asset, and flagging every one of them would bury the
    real blobs. A bare payload string has no such prefix and still fires.
    """
    best = 0.0
    best_token = ""
    best_start = 0
    for match in _RE_LONG_TOKEN.finditer(text):
        token = match.group(0)
        if len(token) < min_length or is_data_uri_payload(text, match.start()):
            continue
        score = shannon_entropy(token)
        if score > best:
            best, best_token, best_start = score, token, match.start()
    if best < threshold or not best_token:
        return []
    line_no = _line_of(text, best_start)
    return [
        Signal(
            rule_id="heuristic.high_entropy_blob",
            description=f"high-entropy blob ({best:.2f} bits/char, {len(best_token)} chars)",
            weight=15,
            line=line_no,
            excerpt=_excerpt(best_token),
        )
    ]


def dangerous_call_names(text: str) -> set[str]:
    """Return the set of dangerous function names called in ``text``."""
    return {m.group(1).lower() for m in _RE_DANGEROUS_CALL.finditer(text)}


def obfuscation_call_names(text: str) -> set[str]:
    """Return the set of decoder function names called in ``text``."""
    return {m.group(1).lower() for m in _RE_OBFUSCATION_CALL.finditer(text)}


def has_user_input(text: str) -> bool:
    """Return True if ``text`` reads a PHP superglobal."""
    return _RE_INPUT.search(text) is not None


__all__ = [
    "ASP_SUFFIXES",
    "CGI_SUFFIXES",
    "DANGEROUS_FUNCTIONS",
    "JSP_SUFFIXES",
    "OBFUSCATION_FUNCTIONS",
    "USER_INPUT_SOURCES",
    "Signal",
    "dangerous_call_names",
    "detect_embedded_php",
    "detect_asp_taint_flow",
    "detect_cgi_taint_flow",
    "detect_high_entropy",
    "detect_jsp_taint_flow",
    "detect_obfuscation",
    "detect_taint_flow",
    "excerpt_at",
    "has_user_input",
    "looks_like_php",
    "mask_php_comments",
    "max_token_entropy",
    "obfuscation_call_names",
    "shannon_entropy",
]
