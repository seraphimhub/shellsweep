# shellsweep

[![PyPI](https://img.shields.io/pypi/v/shellsweep)](https://pypi.org/project/shellsweep/)
[![Python versions](https://img.shields.io/pypi/pyversions/shellsweep)](https://pypi.org/project/shellsweep/)
[![CI](https://github.com/seraphimhub/shellsweep/actions/workflows/ci.yml/badge.svg)](https://github.com/seraphimhub/shellsweep/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/pypi/l/shellsweep)](LICENSE)

Lightweight web shell and exposed-file scanner for small hosting owners and VPS
operators.

`shellsweep` has two jobs:

- **`hunt`** walks a local web root and scores every file for web shell
  indicators: dangerous calls, user input flowing into them, obfuscation,
  unexpected locations, disguised filenames, and polyglot media. It covers PHP
  as well as JSP, ASP/ASPX, and CGI.
- **`exposed`** requests a catalogue of sensitive paths on a domain and checks
  the response body, not just the status code.

It is read-only. `hunt` never deletes, quarantines, or rewrites a file, and
`exposed` only sends `GET` requests.

> **Use `exposed` only on domains you own or have written permission to test.**
> Scanning third-party sites may be illegal where you live. The command prints
> this warning on every run.

## Project status

0.4.0 is the release candidate under review; 0.3.1 is the version published on
PyPI. The version stays in 0.x until the detection rules settle, so a minor
release can change a score or a rule id. Things you can build on do not change
inside 0.x: the exit codes, the `confirmed` / `likely` / `possible` levels, and
the field names of the JSON documents. Output only gains fields. Every change is
listed in [CHANGELOG.md](CHANGELOG.md).

## Why another scanner

Small sites get compromised through an uploaded script with an innocent name,
not through a sophisticated zero-day. The usual advice is "run a big malware
scanner", which is often too heavy for a 1 GB VPS or a shared hosting account.
`shellsweep` is a single Python package with one dependency (PyYAML), starts in
about half a second, and reports the reasons behind a score so you can judge
the context instead of trusting a binary verdict.

## Install

```bash
pipx install shellsweep
# or: pip install shellsweep
```

Requires Python 3.9 or newer. PyYAML is the only runtime dependency.

To upgrade a copy that is already installed:

```bash
pipx upgrade shellsweep
# or: pip install --upgrade shellsweep
```

To work on the code itself, install from a checkout:

```bash
git clone https://github.com/seraphimhub/shellsweep.git
cd shellsweep
pipx install -e .
# or: pip install -e .
```

An editable install reads `src/` directly, so a `git pull` shows up without
reinstalling. A plain `pip install .` copies the code once and stays behind.

### Update notices

After an interactive run, `shellsweep` checks PyPI for a newer release and
prints a hint on stderr. The check runs after `hunt`, after `exposed`, for
`--list-rules`, and for `--version`:

```text
Update available: shellsweep 0.2.4 (installed 0.2.3)
Upgrade: pipx upgrade shellsweep  or  pip install --upgrade shellsweep
```

The check never writes to stdout, so `--json` and `--sarif` stay clean. It is
skipped when stderr is not a terminal, under CI, and when
`SHELLSWEEP_NO_UPDATE_CHECK=1` is set. The cached answer lives in
`$XDG_CACHE_HOME/shellsweep/update.json` (or `~/.cache/shellsweep/update.json`)
and contains only a timestamp and a version string. It sends one HTTPS `GET`
to `pypi.org` and no other data.

A known newer release is remembered for 24 hours. An "up to date" answer is
checked again after one hour, and a failed request after 15 minutes, so a new
release does not stay hidden for a day. Both subcommands accept
`--no-update-check` to skip the check for one run and `--check-update` to query
PyPI now, ignoring the cache and the terminal guard.

From a source checkout you can also run it in place, without installing:

```bash
PYTHONPATH=src python -m shellsweep hunt /var/www/html
```

## Usage

### Hunt a web root

```bash
shellsweep hunt /var/www/html
```

Report only high-confidence files:

```bash
shellsweep hunt /var/www/html --min-score 60
```

Machine-readable output:

```bash
shellsweep hunt /var/www/html --json > findings.json
shellsweep hunt /var/www/html --sarif > findings.sarif
```

`--sarif` is SARIF 2.1.0, which GitHub code scanning and most CI dashboards can
ingest directly.

Your own YARA rules can add signals on top of the built-in ones:

```bash
pip install 'shellsweep[yara]'
shellsweep hunt /var/www/html --yara-rules ./my-rules
```

Rules are `*.yar` / `*.yara` files in one directory. `weight` (0-100) or
`severity` (critical/high/medium/low/info) sets the contribution, `description`
is the reason, and `author` and `reference` appear in the JSON signal. A broken
rule fails with exit 2 naming the file. This extra is experimental: the core
has no YARA dependency, and `--yara-rules` without the extra prints an install
hint instead of a traceback. Each rule file may spend at most 10 seconds
matching one file; on timeout that file simply gets no signal from that rule
file. Two example rules are in `docs/examples/yara/example_rules.yar`.

Example output:

```text
LEVEL   SCORE  PATH
------------------------------
HIGH       87  wp-content/uploads/2024/logo.php
              user input stored in $cmd reaches system() 2 line(s) later (+2 more)
              access: active: 4 request(s) from 203.0.113.7 (4) at 10/Dec/2026:09:12:44 .. 10/Dec/2026:09:19:02; POST 200 (3), GET 200 (1)
HIGH       96  wp-content/cache/block.php
              decoded payload handed straight to eval (+6 more)

Scan complete
  root:     /var/www/html
  scanned:  1842 file(s) in 0.41s
  rules:    44 loaded
  skipped:  17 by type, 3 by size, 2 excluded dir(s), 0 symlink(s), 0 unreadable
  findings: 2 high  0 medium  0 low
Access log: 4 request(s) matched flagged file(s).
```

Useful flags:

| Flag | Purpose |
| --- | --- |
| `--min-score N` | Only report files scoring at least N (default 25). |
| `--rules DIR` | Load your own YAML/JSON rule set instead of the bundled one. |
| `--list-rules` | Print the loaded rules (id, weight, type, description) and exit. |
| `--ext LIST` | Scan only these extensions, e.g. `php,js`. |
| `--exclude LIST` | Extra directory names to prune. |
| `--max-size BYTES` | Skip files larger than this (default 2 MiB). |
| `--follow-symlinks` | Follow symlinked files and directories (off by default). |
| `--no-context` | Disable location, filename, permission, and magic-byte checks. |
| `--json` | Emit the JSON document instead of the table. |
| `--sarif` | Emit SARIF 2.1.0. |
| `-v` | List every reason per finding, not only the strongest. |
| `--access-log FILE` | Correlate findings with an nginx/Apache access log. |
| `--fail-on LEVEL` | Exit 1 only for findings at `low`, `medium`, or `high` (default `low`). |
| `--wordpress` | Verify core files against the official checksum API. |
| `--wp-locale LOCALE` | Locale for the checksum lookup (default `en_US`). |
| `--baseline FILE` | Write current findings as a baseline. |
| `--diff FILE` | Report only new or worsened findings compared with a baseline. |
| `--check-update` | Query PyPI for a newer release now, ignoring the cache and terminal guard. |
| `--no-update-check` | Skip the cached release check after this run. |

### Check a domain for exposed files

```bash
shellsweep exposed https://example.com
```

The checker sends one request to a random path first. If the site answers that
with a normal-looking page (a soft 404), candidate responses that match it are
discarded. Each remaining response must pass a content validator: `.env` needs
`KEY=value` lines, `.git/HEAD` needs a ref, a SQL dump needs DDL, and so on. A
redirect to another host is refused before a request is sent there, so a target
cannot turn the check into a request to an internal service.

```text
CONF          STATUS  PATH
--------------------------
confirmed        200  https://example.com/.env
                    environment file with KEY=value entries
confirmed        200  https://example.com/.git/
                    Git repository exposed (/.git/, /.git/HEAD)
likely           200  https://example.com/phpmyadmin/index.php
                    phpMyAdmin reachable

Exposure check complete
  target:   https://example.com
  checked:  56 path(s) in 2.14s
  exposed:  2 confirmed  1 likely  0 possible
```

The bundled catalogue covers six families:

| Family | Examples |
| --- | --- |
| Credentials | `.env` and its variants, PHP and WordPress configuration backups, `.htpasswd` |
| Keys | SSH and TLS private keys, AWS credentials, npm and Composer tokens, Docker registry credentials |
| Version control | `.git/HEAD`, `.git/config`, `.git/logs/HEAD`, `.svn/entries`, `.DS_Store` |
| Backups and dumps | zip, tar.gz, SQL dumps |
| Debug and admin | `phpinfo()`, server status, Adminer, phpMyAdmin, Spring Boot Actuator, Prometheus metrics |
| Logs and listings | PHP, Laravel and WordPress logs, exposed directories |

Evidence never reprints a secret. Key identifiers are masked, a private key
shows only its PEM header, and a registry token is reported by its entry shape.

HTTP behaviour: `GET` only, a truthful `shellsweep/<version>` User-Agent, a
per-request timeout, and a global delay between requests. TLS verification is
on by default. A connection failure, a timeout, a `429`, or a `5xx` is tried
once more after a short wait, and a `Retry-After` header is honoured up to five
seconds. A `404` or a `403` is an answer about the path, so it is never retried.

| Flag | Purpose |
| --- | --- |
| `--paths FILE` | Load a custom path catalogue; see `src/shellsweep/data/paths.yaml` for the format. |
| `--path PATH` | Also check `PATH`, on top of the catalogue. Repeatable. |
| `--wordlist FILE` | Also check every path in `FILE`, one per line. |
| `--timeout SECONDS` | Per-request timeout (default 10). |
| `--concurrency N` | Parallel requests (default 4). |
| `--delay SECONDS` | Minimum gap between requests (default 0.2). |
| `--retries N` | Retry a failed connection or a `429`/`5xx` N times (default 1, `0` disables). |
| `--insecure` | Skip TLS certificate verification (lab and self-signed hosts only). |
| `--json` | Emit the JSON document instead of the table. |
| `--sarif` | Emit SARIF 2.1.0, with one rule per checked path. |
| `--baseline FILE` | Write the current exposures to `FILE` as a baseline. |
| `--diff FILE` | Report only exposures that are new or worse than in a baseline. |
| `-v` | Show the matched evidence for every result. |
| `--fail-on LEVEL` | Exit 1 only for results at `low`, `medium`, or `high` (default `low`). |
| `--check-update` | Query PyPI for a newer release now, ignoring the cache and terminal guard. |
| `--no-update-check` | Skip the cached release check after this run. |

A `confirmed` result counts as high, a `likely` result as medium, and a
`possible` result as low, so `--fail-on high` makes CI fail only on confirmed
exposures. `--sarif` writes the same results for a code-scanning dashboard
(`confirmed` as `error`, `likely` as `warning`, `possible` as `note`), and
`--json` is the format for a script.

#### Checking your own paths

A wordlist adds paths without touching the bundled catalogue. One path per
line, an optional validator kind as the second column, and `#` for a comment:

```text
.env.client
backup-2024.zip zip
admin/ listing
```

```bash
shellsweep exposed https://example.com --wordlist my-paths.txt
shellsweep exposed https://example.com --path .env.local --path .git/HEAD
```

A line with no kind gets `auto`, which runs every validator against the
response and keeps the strongest match. The kind names are the keys in
`src/shellsweep/data/paths.yaml`, and `--paths FILE` accepts the same names.
Paths already in the catalogue are not requested twice.

#### Running the same check every day

A scheduled check reports the same known exposures every night, so the alert
stops being read. Record a baseline once, then ask for the difference:

```bash
shellsweep exposed https://example.com --baseline known.json
shellsweep exposed https://example.com --diff known.json
```

A path in the baseline is suppressed while its confidence stays the same. A
path that gets worse - `possible` becomes `confirmed` - is reported again. The
closing line counts what was suppressed, the JSON carries `diff_applied` and
`suppressed`, and the exit code follows the diff, so CI fails only on a new
exposure. A baseline recorded for another target prints a warning and is still
used as a list of known paths.

### Updating rules without upgrading the tool

Rules ship inside the package, so a new detection normally arrives with a new
release. To use a newer or locally tuned rule set without upgrading:

```bash
shellsweep hunt /var/www/html --rules /etc/shellsweep/rules
```

Point `--rules` at a directory of YAML or JSON files and the bundled set is
ignored. Use `shellsweep hunt --list-rules --rules DIR` to see what a
repository of rules loads to, and keep a copy of the directory under version
control so a change can be reviewed and reverted.

## What it detects

**Execution and input flow**

- `eval`, `assert`, `create_function`, `preg_replace` with `/e`
- `system`, `exec`, `shell_exec`, `passthru`, `proc_open`, `popen`, `pcntl_exec`
- Superglobals (`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_FILES`,
  the request line in `$_SERVER`, `getenv('HTTP_*')`, `php://input`) flowing
  into an execution sink, directly or through a variable
- The same flow in JSP (`request.getParameter` to `Runtime.exec`), ASP/ASPX
  (`Request` to `Process.Start`), and CGI/shell (`$QUERY_STRING`, `%ENV`, or
  `param()` to `exec`, `system`, or a backtick command), including through one
  intermediate variable
- Dynamic dispatch through a runtime-built function name
- Taint flow stops at a sanitizer: `intval()`, `escapeshellarg()`, a hash, or a
  cast means the value cannot carry a command, and is not reported
- Commented-out code and comments are ignored, so a docblock that quotes a
  dangerous call does not score
- A method named like a PHP function (`$redis->eval()`, `$host->exec()`) or a
  function declaration is not an execution call, and a quoted literal passed to
  `eval()` or `assert()` is not a runtime payload. A bare `getenv()` reads the
  process environment; only `getenv('HTTP_*')` carries request data

**Obfuscation**

- `base64_decode`, `gzinflate`/`gzuncompress`/`gzdecode`, `str_rot13`
- Decoded payload handed straight to `eval`
- `chr()` chains, long `\x` escape runs, concatenated encoded fragments
- Variable variables (`$$name`), multiple decoders in one file
- High-entropy blobs in long tokens. The base64 payload of a `data:` URI is
  an inline asset, not a blob, and is skipped

**File context**

- A file with no extension, or with an extension the scanner does not know,
  whose first 512 bytes hold `<?php`, `<?=`, or a `#!` line. A shell uploaded
  as `shell` is invisible to an extension filter, so the header is checked.
- Executable code inside `uploads/`, `cache/`, `images/`, `tmp/`, and similar
  directories
- Disguised names: `logo.php.gif`, `shell.php.bak`, hidden dotfiles
- World-writable code, unexpected executable bits
- Recently modified code in an untrusted directory
- Magic bytes versus extension, including a valid image header followed by
  `<?php`
- PHP source inside a file named as a media or archive file (`avatar.jpg`),
  which needs no header and passes every extension and MIME check
- A PHP payload behind a valid JPEG, PNG, or GIF header (polyglot). The block
  from `<?php` to `?>` is scored with the PHP rules and heuristics, and the line
  numbers point into the original image file

**Archives**

- Zip, tar, tar.gz, tar.bz2, tar.xz, and single-stream gzip/bzip2/xz files are
  opened in memory. Source-bearing members are scored with the normal rules and
  reported as `archive.zip!member.php`, including nested archives. Total bytes,
  member count, compression ratio, and nesting depth are capped, path-traversal
  names are skipped, and nothing is extracted to disk. Archive inspection is
  **on by default** in every `hunt` run; 0.4.0 has no flag to turn it off, so a
  clean deployment bundle with a flagged member will be reported per member.

**JSP, ASPX, and CGI**

- `Runtime.getRuntime().exec()`, `ProcessBuilder`, the Java script engine, and
  a class loaded by name then instantiated
- Classic ASP `CreateObject("WScript.Shell")`, `Process.Start`, and the
  China Chopper one-liner (`eval(Request...)`)
- CGI and Perl scripts that hand a request parameter to `system`, `exec`, or a
  piped `open`, and command substitution fed by `QUERY_STRING` or `%ENV`. A
  `#!/usr/bin/env` shebang is not request data
- Known JSP/ASPX panel markers (jspspy, aspxspy, Behinder, Godzilla, AntSword)
- JSP or ASP code renamed to `.txt`, `.html`, or `.js`
- A JSP or ASPX file inside `uploads/` and similar directories counts as
  executable code, the same as PHP

Files ending in `.jsp`, `.jspx`, `.asp`, `.aspx`, `.cgi`, `.pl`, and `.sh`
are scanned by default, next to the PHP set. Use `--list-rules` to see the ids
of the JSP, ASP, and CGI rules.

**Signatures**

- Known shell panel markers (c99, r57, b374k, WSO, and others)
- File-manager controls, login bypass, and a reverse-connect primitive: an
  outbound socket that hands the connection to a shell. A plain TCP client does
  not count.
- `.htaccess`/`.user.ini` directives that execute images as PHP, and a rewrite
  that funnels traffic to a disguised target (the stock WordPress front
  controller is not reported)
- Crypto miners and spam relay code

**WordPress core (opt-in)**

`--wordpress` reads `$wp_version`, fetches the official MD5 list from
`api.wordpress.org`, and reports modified, missing, or unknown executable files
in `wp-admin/` and `wp-includes/`. This check is factual, not heuristic.

## Scoring

Every signal contributes weight. The total is capped at 100:

| Score | Level |
| --- | --- |
| 1–24 | low |
| 25–59 | medium |
| 60–100 | high |

One rule counts once per file, no matter how many times it matches. A single
`system()` call is a hint; a superglobal flowing into it, inside an upload
directory, with a disguised filename, is a conviction. The report always lists
the reasons so you can see which combination produced the score.

Overlapping rules do not add up in full. Signals are grouped by line and rule
family (`php.*`, `heuristic.*`, `context.*`). In a group the heaviest weight
counts completely and every other weight in that group adds 25%. One line like
`eval(gzinflate(base64_decode(...)))` is one call, so it earns the heaviest
rule plus a fraction of the rest, not five full weights. File-level checks with
no line number form one group per family.

A finding built only from context - an upload directory, a disguised name, a
recent mtime - is capped at medium (59) and printed with `[context-only]`. It
says the file is in the wrong place, not what it does, so it must not look like
a content finding.

A commented-out call adds no weight, and neither does request data that passes
through `intval()`, `escapeshellarg()`, `basename()`, a hash, or a cast. Those
values cannot carry a command, so the pair is not reported.

Request data that reaches an execution function directly is the one construct
that reaches HIGH on content alone. `eval($_POST['c'])` and
`system($_GET['c'])` score 66 and 64 without any location, filename, or
permission signal, so `--fail-on high` catches the ordinary uploaded shell. An
assigned flow (`$c = $_GET['c']; system($c);`) stays at medium until something
also says the file does not belong where it is.

An access log can raise a score. A 2xx POST, or a 2xx request carrying a
parameter such as `cmd` or `c`, adds 10 points and marks the file `active`; it
is then sorted to the top. A request that only produced 404 or 403 raises
nothing. Every excerpt and path is sanitised before printing, so control bytes
in a filename show up as `\x1b` text, never as a terminal command.

## Adding a rule

Rules are YAML files under `src/shellsweep/rules/`. Add a file or extend an
existing one:

```yaml
version: 1
rules:
  - id: php.example_check
    description: what the match means
    type: regex
    weight: 20
    flags: i
    file_types: [php, phtml, inc]
    patterns:
      - '\bexample_function\s*\('
    tags: [php, example]
```

Rules are validated on load. Duplicate ids, unknown types, unknown flags,
weights outside 0-100, `negate` on a non-path rule, non-numeric entropy fields,
and invalid regular expressions fail with exit code 2 rather than being
silently skipped. Keep weights conservative: a pattern that appears in ordinary
frameworks should score low on its own.

Entropy and path-glob rules are also supported (`type: entropy`, `type: path`).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Clean, nothing at or above `--fail-on` |
| 1 | At least one finding at or above `--fail-on` (default `low`) |
| 2 | Usage or runtime error |

These are stable so the tool can run from cron or CI without parsing output.
`--fail-on medium` or `--fail-on high` also works with `exposed`, where
`confirmed` maps to high, `likely` to medium, and `possible` to low.

## Benchmarks

Measured on 2026-12-14 with the 0.4.0 tree, seed `20261210`, dev fraction 0.7,
content score unless a table says otherwise. The 0.3.1 run on the same corpus
and seed is the baseline in the before/after table below. The corpus manifest
is `benchmarks/corpus-manifest-2026-12-14.json`, SHA256
`909cce6a0795605cf574578606f7c0103f6fdcbf24f796c7715330f639e46d0f`; it records
the 0.3.1 run. The full 0.4.0 report stays outside the repository, and
`tools/check_numbers.py` verifies the figures in this section against it.

The shell corpus holds 1102 samples after dedup: 666 PHP and 436 in other
languages. 18 of them come from the LandGrey bypass set (8 PHP, 6 ASP, 4 JSP)
and are measured apart. Dedup drops exact byte duplicates only; a re-encoded
copy of the same shell stays. A file with an image or archive header is a shell
only when it carries a tag that starts code for its language; 11 such files are
out of the set. The clean corpus holds 38563 files from five projects.

The split is by source subfolder, such as `tennc-webshell/php` or
`blackarch-webshells/php`, not by family. One family can appear on both sides.
The holdout has 86 PHP shells, and 60% of them come from one group. Its clean
side has two projects, matomo and laravel. With 86 samples the confidence
interval is wide; read these numbers as a range, not a point.

The **holdout clean side is not fully independent**: false-positive patterns
from Laravel were inspected while the rules in this release were being tuned,
and Laravel sits on the holdout side. Its FP rate is therefore optimistic.
The headline false-positive figures for this release are the fresh-clean
projects below, which were never used for tuning.

### Holdout, content score

| Threshold | Recall | Clean flagged | FP rate |
| --- | --- | --- | --- |
| ≥25 (medium) | 77/86 = 89.5% | 9/11752 | 0.08% |
| ≥40 | 67/86 = 77.9% | 0/11752 | 0.00% |
| ≥60 (high) | 61/86 = 70.9% | 0/11752 | 0.00% |

At ≥60 no clean file is flagged. For zero events the interval is one-sided:
0 out of 11752 gives a 95% upper bound of 0.026%.

FP rate is the main measure. It does not depend on how many shells the corpus
holds; precision does. Here the ratio is 86 shells to 11752 clean files, about
1:137, so precision at ≥25 is 89.53% in the 0.4.0 run. A corpus with a higher
share of shells gives higher precision at the same FP rate.

Dev, content score: 190/201 = 94.5% at ≥25 with 21/26811 clean flagged
(0.08%); 181/201 = 90.0% at ≥40 with 0/26811 flagged; and 162/201 = 80.6% at
≥60 with 0/26811 flagged.

### All kept samples

| Bucket | Samples | ≥25 | ≥40 | ≥60 |
| --- | --- | --- | --- | --- |
| Independent PHP, dev + holdout | 287 | 267 (93.0%) | 248 (86.4%) | 223 (77.7%) |
| Heuristic-only labels | 371 | 234 (63.1%) | 178 (48.0%) | 127 (34.2%) |
| Non-PHP, all languages | 426 | 210 (49.3%) | 126 (29.6%) | 90 (21.1%) |
| LandGrey bypass set | 18 | 4 (22.2%) | 3 (16.7%) | 0 |
| All kept | 1102 | 715 (64.9%) | 555 (50.4%) | 440 (39.9%) |

Heuristic-only labels are circular: the label comes from the same heuristics
the scanner uses, so that row measures agreement, not detection. The non-PHP
rules are weaker than the PHP rules. The bypass set has 18 samples from one
repository, and none of them reach high.

On the clean side, all 38563 files: 30 flagged at ≥25 (0.08%), 0 at ≥40, and
0 at ≥60. Before/after at ≥25, holdout clean flagged went from 33/11752 to
9/11752 and dev from 99/26811 to 21/26811. Dev recall at ≥25 moved from
193/201 = 96.0% to 190/201 = 94.5%: three dev shells whose only evidence was a
quoted-string `eval()` or a same-name method call dropped below the threshold.
That trade is recorded here because it costs more than one percentage point of
dev recall, and the false-positive reduction (99 to 21 on dev) is the reason
for it. Holdout recall at ≥25 did not move.

### Holdout misses at ≥25

The nine holdout shells below medium in the 0.4.0 run are, by family: upfile 6,
r57 1, c99 1, and wso 1. The other holdout families are fully recalled at ≥25:
b374k 3/3, godzilla 4/4, and phpspy 3/3. The upfile label is weak: the family
name comes from a folder, not from a banner. Without upfile, holdout recall at
≥25 is 47/50 = 94.0%, unchanged from 0.3.1. Per-family figures at ≥40 and ≥60
are not published for 0.4.0 because the harness report does not record them;
only the totals above are claimed.

Context signals cannot be measured on this corpus. The files are downloads,
with no site around them, so neighbour and deployment-path signals are absent.
The tables report the content score. The full score with context keeps the same
holdout recall and flags 28 more clean holdout files at ≥25.

ClamAV 1.4.7 with database 28210 ran on the same 39665 files in the 0.3.1
benchmark (the 0.4.0 run above was made without `--comparators`). It flagged
330 of 1102 shells (29.9%): 237 of the 658 main PHP shells, 93 of the 436
non-PHP shells, and 0 of the 18 bypass samples. It flagged 0 of the 38563 clean
files. The corpus is unchanged, so those counts still describe how much of it
carries a ClamAV signature; they are not a 0.4.0 measurement.

### Fresh clean projects (not used for tuning) — headline FP figures

Two official releases never used to set the rules were measured once with
0.4.0: Nextcloud 30.0.0 flagged 98 of 21471 scanned files at ≥25 (1 at ≥40, 0
at ≥60) and Drupal 11.1.0 flagged 9 of 15772 at ≥25 (0 at ≥40 and ≥60).
Combined: **107/37243 flagged at ≥25 (0.29%), 1 at ≥40, and 0 at ≥60**. The
public 0.3.1 scanner on the same trees flagged 111/37243 at ≥25 (Nextcloud
104→98; Drupal 7→9), so the fresh trees barely move between
releases even though the tuning corpus improves sharply. No rule was
adjusted after seeing those counts. Nextcloud's higher ≥25 rate is a
known limitation of this release: 83 of its 98 findings are location-only
(`apps/files/` matches the untrusted `files` directory name) and 10 more are
PHP snippets quoted in the administrator documentation. The categories are
detailed in `docs/BENCHMARK.md`; no rule was tuned on them. Treat the fresh-clean ≥25 rate, not the holdout rate, as
the expected false-positive level on a large unseen PHP codebase.

### Before and after the label rules

The corpus filter changed after the first run, so the tables above are not the
first ones. The first run labelled 1094 files. A second run fixed how the
walker reads an extensionless file and stopped counting image-only files as
shells, which gave 1086. The final run accepts a short PHP tag and classifies a
`.php` file by its content; it gives 1102 samples. 14 renamed `.php` files (12
of them in another language) and 2 image polyglots joined the set, and 11
images without a code tag are still left out. Holdout recall stayed at 77/86 =
89.5%, dev recall moved from 194/201 to 193/201, and the FP rate at ≥25 stayed
at 0.28%. The rule reads names and bytes, never a score.

Git commits pin the four shell repositories and the laravel and symfony trees;
SHA256 pins the wordpress, matomo, and phpmyadmin archives. The manifest
records both.

Reproduce with:

```bash
CORPUS=/path/to/corpus
PYTHONPATH=src python tools/benchmark.py \
  --shells "$CORPUS/shells/tennc-webshell" \
  --shells "$CORPUS/shells/blackarch-webshells" \
  --shells "$CORPUS/shells/johntroony-php-webshells" \
  --shells "$CORPUS/shells/landgrey-bypass" \
  --clean "$CORPUS/clean/wordpress-6.8.2" \
  --clean "$CORPUS/clean/phpmyadmin-5.2.3" \
  --clean "$CORPUS/clean/matomo-6.0.0" \
  --clean "$CORPUS/clean/laravel-framework-13.46.0" \
  --clean "$CORPUS/clean/symfony-8.2.1" \
  --wordpress "$CORPUS/clean/wordpress-6.8.2" \
  --seed 20261210 --dev-fraction 0.7 \
  --manifest "$CORPUS/manifest.json" --out "$CORPUS/report.json" \
  --comparators
```

`--comparators` runs ClamAV on the corpus when `clamscan` and its signature
database are present. A missing tool is reported as skipped, with the reason.

The sample corpus is kept outside this repository. It contains real malware and
must never be committed; the fixtures under `tests/fixtures/` are synthetic
look-alikes that trigger the same rules without being executable.

The method, the per-family tables, and the before/after of the label fix are in
[docs/BENCHMARK.md](docs/BENCHMARK.md).

## Limitations

What the scanner assumes and where it stops is in
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

- This is a heuristic scanner. **A clean result does not prove a site is
  clean.** A shell written to avoid these patterns can pass, and a legitimate
  framework can look suspicious for the wrong reasons.
- No deobfuscation engine. Encoded payloads are flagged, not decoded and
  analysed.
- Media files are read at their edges only: the first and last 8 KiB. A payload
  placed in the middle of a large asset is not seen. Archives are opened in
  memory, but a member that exceeds the byte, count, ratio, or depth limits is
  skipped, and a member without a source extension is only read when its first
  bytes look like code.
- `exposed` checks the bundled catalogue plus whatever `--path` and
  `--wordlist` add. It does not crawl links or guess names, so a path nobody
  listed is not checked, and a custom 404 page that returns a valid-looking
  file can still fool the validators. Treat "confirmed" as strong evidence,
  not proof.
- `--wordpress` needs network access to `api.wordpress.org`. Without it the rest
  of the scan still runs.
- Rules are tuned against a clean WordPress tree, which costs recall at the
  margin: some files reported at ≥25 by an earlier build now score below it.
- The non-PHP flow check follows one intermediate variable within six lines.
  A value passed through a helper function, an array field, or more variable
  hops can still be missed.
- Comments are ignored in PHP files only. A shell signature quoted in a JSP or
  ASP comment is still scored.
- Symlinks are skipped by default. `--follow-symlinks` follows both file and
  directory links, and a directory already visited by its real path is skipped,
  so a link back to a parent cannot make the walk loop or scan a tree twice.
  Traversal is iterative, so a deeply nested tree cannot raise `RecursionError`.
- Files over 2 MiB are skipped unless `--max-size` raises the limit.
- A file with no known extension is judged by its first 512 bytes. A shell that
  puts its open tag past that window is skipped. An explicit `--ext` list turns
  this header check off, because the flag asks for exactly those types.

If a finding is real, preserve evidence before deleting anything: a compromised
site often has more than one entry point.

## Development

```bash
python -m venv .venv
. .venv/bin/activate
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy src/
pytest -q
python -m build
```

CI runs lint and tests on Linux at Python 3.9 through 3.13, on macOS at 3.9,
3.12, and 3.13, and on Windows at 3.9 and 3.13.

The package ships a `py.typed` marker (PEP 561), so an editor or a `mypy` run
in a project that depends on `shellsweep` uses the annotations instead of
ignoring them.

## License

MIT. See [LICENSE](LICENSE).
