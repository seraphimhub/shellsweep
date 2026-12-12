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

#: Superglobals and request helpers that carry attacker-controlled data in PHP.
USER_INPUT_SOURCES = (
    "$_GET",
    "$_POST",
    "$_REQUEST",
    "$_COOKIE",
    "$_FILES",
    "$_SERVER['HTTP_",
    '$_SERVER["HTTP_',
    "$HTTP_GET_VARS",
    "$HTTP_POST_VARS",
    "$HTTP_RAW_POST_DATA",
    "php://input",
)

#: Functions that execute code or a command. Input reaching one of these is the
#: strongest single indicator of a shell.
EXECUTION_SINKS = (
    "eval",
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
_RE_INPUT = re.compile(
    "|".join(re.escape(src) for src in USER_INPUT_SOURCES) + r"|getenv\s*\(",
    re.IGNORECASE,
)

# A single long contiguous run of characters with no whitespace: typical of a
# packed or encoded payload blob sitting in a source file.
_RE_LONG_TOKEN = re.compile(r"[A-Za-z0-9+/=_\-]{40,}")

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

_RE_EVAL_LIKE = re.compile(r"\b(?:eval|assert|create_function)\s*\(\s*['\"]", re.IGNORECASE)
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
    a regex rule hit are reported and scored identically.
    """

    rule_id: str
    description: str
    weight: int
    line: int = 0
    excerpt: str = ""

    def as_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "description": self.description,
            "weight": self.weight,
            "line": self.line,
            "excerpt": self.excerpt,
        }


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


def _find_sink(line: str) -> tuple[str, str] | None:
    """Return ``(kind, function_name)`` for the first sink on a line."""
    match = _RE_EXEC_SINK.search(line)
    if match:
        return "exec", match.group(1)
    match = _RE_FILE_SINK.search(line)
    if match:
        return "file", match.group(1)
    return None


def detect_taint_flow(text: str, window: int = 6) -> list[Signal]:
    """Find user input that reaches a dangerous call.

    Two passes over the file:

    1. Direct flow - input and a sink on the same line.
    2. Assigned flow - input is stored in a variable that a sink uses within
       ``window`` lines. This catches ``$cmd = $_GET['c']; system($cmd);``
       without a full parser.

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
    weights = {"exec": (40, 35), "file": (12, 10)}

    for line_no, line in enumerate(lines, start=1):
        has_input = _RE_INPUT.search(line) is not None
        if has_input:
            direct = _find_sink(line)
            if direct is not None:
                kind, func = direct
                weight = weights[kind][0]
                signals.append(
                    Signal(
                        rule_id=(
                            # Same construct as the YAML rule of this name, so
                            # they share an id and one taint flow is never
                            # scored twice.
                            "php.input_to_sink" if kind == "exec" else "heuristic.input_to_file"
                        ),
                        description=f"user input flows directly into {func}()",
                        weight=weight,
                        line=line_no,
                        excerpt=_excerpt(line),
                    )
                )
                # One finding per line is enough; more would just inflate the score.
                continue

        if not has_input:
            continue
        assignment = re.search(r"(\$[A-Za-z_]\w*)\s*=\s*[^;]*", line)
        if not assignment:
            continue
        variable = re.escape(assignment.group(1))
        # Look ahead for that variable reaching a sink.
        for offset in range(1, window + 1):
            index = line_no - 1 + offset
            if index >= len(lines):
                break
            candidate = lines[index]
            if not re.search(variable + r"\s*[^=]", candidate):
                continue
            indirect = _find_sink(candidate)
            if indirect is None:
                continue
            kind, func = indirect
            weight = weights[kind][1]
            signals.append(
                Signal(
                    rule_id=(
                        "heuristic.taint_flow" if kind == "exec" else "heuristic.taint_to_file"
                    ),
                    description=(
                        f"user input stored in {assignment.group(1)} reaches "
                        f"{func}() {offset} line(s) later"
                    ),
                    weight=weight,
                    line=line_no,
                    excerpt=_excerpt(candidate),
                )
            )
            break

    return signals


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
    """Flag a long, high-entropy token - the signature of an embedded blob."""
    score, token = max_token_entropy(text, min_length=min_length)
    if score < threshold or not token:
        return []
    line_no = _line_of(text, text.find(token))
    return [
        Signal(
            rule_id="heuristic.high_entropy_blob",
            description=f"high-entropy blob ({score:.2f} bits/char, {len(token)} chars)",
            weight=15,
            line=line_no,
            excerpt=_excerpt(token),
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
    "DANGEROUS_FUNCTIONS",
    "OBFUSCATION_FUNCTIONS",
    "USER_INPUT_SOURCES",
    "Signal",
    "dangerous_call_names",
    "detect_embedded_php",
    "detect_high_entropy",
    "detect_obfuscation",
    "detect_taint_flow",
    "excerpt_at",
    "has_user_input",
    "looks_like_php",
    "max_token_entropy",
    "obfuscation_call_names",
    "shannon_entropy",
]
