# Changelog

Notable changes to shellsweep. Format loosely follows Keep a Changelog.

## [0.4.0] - 2026-12-14

### Added

- **Optional YARA signals (experimental).** `hunt --yara-rules DIR` compiles
  `*.yar` / `*.yara` files and adds their matches to the score. `weight` or
  `severity` sets the contribution; `description`, `author`, and `reference`
  are read from meta. A broken rule exits 2 naming the file, and a missing
  `yara-python` prints an install hint. The library is an extra
  (`shellsweep[yara]`), never a core dependency. Two inert example rules ship
  in `docs/examples/yara/`.
- **A false-positive gate in CI.** The `fp-gate` job downloads the official
  WordPress 6.8.2 tarball, checks its pinned hash, and fails when
  `tools/fp_gate.py` finds more than three files at ≥25. The limit comes from a
  measured run on that exact tarball (3 finding(s) in 3,183 scanned files), not
  a guess. The gate tree is core only; it does not include the extra plugins
  used in the benchmark corpus, so it is a regression tripwire, not proof that a
  rule change is clean on every project.
- **Archive members are inspected without extracting them.** Zip, tar, tar.gz,
  tar.bz2, tar.xz, and single-stream gzip/bzip2/xz files are opened in memory;
  members holding source are scored with the normal rules and reported as
  `archive.zip!member.php`. Nested archives are followed to a bounded depth.
  Total bytes, member count, compression ratio, and nesting depth are capped;
  path traversal names are skipped. Nothing is written to disk. Contents of a
  compressed member whose decompression looks like a bomb are not read.

### Fixed

- **The update notice was easy to miss.** `--version` and `--list-rules` now run
  the same check as a scan, so the commands users run to see what is installed
  also report a newer release. A cached "up to date" answer is rechecked after
  one hour instead of 24, and a failed PyPI request is retried after 15 minutes
  instead of being remembered for a day.
- **Twenty-six clean findings at ≥25 came from extensionless files.** Scanning
  files without a known suffix added 192 files to the clean corpus and 26
  findings to the 0.3.1 run (106 to 132). Three were `#!/usr/bin/env` scripts
  whose shebang matched the generic `ENV` alternative in the CGI rule; the
  other 23 were Symfony `.phpt` fixtures that evaluate a fixed string. The CGI
  rule now requires `$ENV`/`%ENV` or `param()`, and `eval()` on a quoted literal
  no longer scores in either the YAML rule or its heuristic twin. The same
  extensionless set now contributes no finding at ≥25. On the benchmark corpus
  this costs 1.5 points of dev recall at ≥25 (193/201 to 190/201) while dev
  clean findings at ≥25 fall from 99 to 21; holdout recall at ≥25 is unchanged
  (77/86). The trade is deliberate and recorded in docs/BENCHMARK.md. The three
  dev shells lost at ≥25 all earned their old `php.eval` weight (25) from an
  `eval()` whose first token is a quoted literal: `eval("\$x=gzin"."flate(...)")`
  in b374k 2.2 (score 25 to 0), a JavaScript `eval("(" + responseText + ")")`
  inside a PHP file in the blackbin sample (37 to 12, kept alive only by an
  input-to-`extract()` signal), and `eval("?>".base64_decode(...))` in
  WSO_base64 (42 to 21, kept alive by the entropy and decoder signals). The
  evasion risk is direct: wrapping a payload as `eval("literal" . $decoded)`
  or `eval('literal' . base64_decode(...))` sheds those 25 points, so a shell
  built that way must be caught by its other signals (entropy, decoder stack,
  input flow) or it stays below medium. No rule was re-added for this release,
  because the quoted-literal shape is exactly what 23 clean Symfony fixtures
  use; closing it needs a measured way to tell a literal prefix that decorates
  a decoder call from a literal a test evaluates.
- **A method with the same name as a PHP function was reported as execution.**
  `$redis->eval()`, `$host->exec()`, `public function exec()`, and an empty
  `eval()` in an error string no longer match the command-execution rules.
- **A bare `getenv()` was treated as request input.** Only a header lookup such
  as `getenv('HTTP_X_CMD')` is attacker-controlled; a CLI wrapper reading its
  own environment is no longer a taint source.
- **A comparison was read as a function-name assignment.** `$id = 'eval' ===
  $command` no longer matches the indirect-call rule.
- **Plain `Symlink` was a panel marker.** It is a PHP function and an ordinary
  word in comments; the marker rule keeps the defacement phrases only.
- **A very deep tree no longer crashes the walker.** The recursive directory
  walk could raise `RecursionError` around 1000 levels; traversal now uses an
  explicit stack and keeps the same depth-first order.
- **`exposed` no longer follows a redirect to another host.** `urllib` followed
  the redirect before the final URL was checked, so a target could turn a
  read-only check into a request to an internal service. Redirects are refused
  before a request is sent; same-host redirects still work. A refused redirect is
  reported in `errors` and never produces a finding.

### Not included

The following items from the 0.4.0 work plan are deliberately absent. They
would change scores or add surface area that has not been measured on the dev
split, and this release prefers a smaller, verifiable set of changes.

- **Static PHP deobfuscation** (constant folding, alias resolution, layered
  decode and rescan). The decoder work needs its own FP measurement on the dev
  split; shipping it unmeasured would risk both recall and the CI gate.
- **Deeper dataflow** beyond one intermediate variable, array fields, and
  helper arguments. The current six-line, one-hop check stays.
- **Other-language rules for Python, Node, Ruby, and Go** behind a new default
  extension set. The clean corpus for those languages is not available here, so
  there is no measured FP rate to justify turning them on. `--ext` can already
  be used to scan those files with the existing signatures.
- **Non-PHP recall work and Godzilla coverage.** The non-PHP set still scores
  low; a content rule tuned without a larger clean non-PHP corpus would risk
  false positives.
- **Ecosystem extras**: CI/GitLab templates, `--webhook`, a standalone HTML
  report, `--header`, `--proxy`, basic/bearer auth, limited crawling, and
  `README.id.md`. No external delivery is performed by this release.
- **Quarantine/restore and `.deb`/`.rpm` packages** remain planned, not shipped.

## [0.3.1] - 2026-12-14

A measurement release. Every detection rule is unchanged: apart from the
version string, `src/` is identical to 0.3.0. This release ships the method,
the corpus manifest, and the documents that the README numbers refer to.

### Added

- **A benchmark method.** `docs/BENCHMARK.md` records the pinned corpus, the
  label rules, the split, the tables, and the command and seed needed to
  reproduce the run. `benchmarks/corpus-manifest-2026-12-14.json` names every
  sample by hash, label, and split, and holds no file bytes.
- **A threat model.** `docs/THREAT_MODEL.md` states the assets, the assumed
  adversary, the trust boundary, the failure modes, and the non-goals.
- **A ClamAV comparison mode.** `tools/benchmark.py --comparators` runs
  `clamscan` on the corpus when its signature database is present and reports
  the counts. A missing tool is marked skipped, with the reason.
- **Issue templates** for a false positive and a missed detection.

### Changed

- The benchmark harness classifies a `.php` file by its content, accepts a
  short PHP open tag, and reads an extensionless file the way the walker does.
  The README and `docs/BENCHMARK.md` record the run before and after the label
  rules changed.

## [0.3.0] - 2026-12-13

### Added

- **A cached update notice.** After an interactive run, `shellsweep` asks PyPI
  whether a newer release exists, at most once every 24 hours, and prints the
  upgrade commands on stderr. It is skipped when stderr is not a terminal,
  under CI, or when `SHELLSWEEP_NO_UPDATE_CHECK=1` is set. `--check-update`
  forces a check now and `--no-update-check` skips it for one run.

## [0.2.3] - 2026-12-13

### Fixed

- **`--follow-symlinks` now follows directory links.** The walker tested
  `is_dir(follow_symlinks=False)`, so a symlinked directory fell through to the
  file check, which is false for a directory, and was dropped whether or not
  the flag was set. Only file symlinks were followed. A visited directory is
  now tracked by its real path, so a link back to a parent is skipped instead
  of looping.

## [0.2.2] - 2026-12-13

A pass over five false positives found on a clean tree. Each one stays
reported when the file really is a shell.

### Fixed

- **A request superglobal named in prose is no longer a finding.** The
  `shell.php_in_static_file` rule matched `$_GET[...]` on its own, so a readme,
  a changelog, or a security note in a `.txt` or `.js` file reached medium with
  no PHP in it. The pattern now needs a PHP open tag in front of the read; a
  payload renamed to `.txt` carries one and is still reported.
- **A stock WordPress `.htaccess` is not a rewrite hijack.** The rule matched
  the front controller every WordPress site ships (`RewriteRule . /index.php
  [L]`). A rewrite whose target is `index.php` is now ignored, while one that
  serves an image as code still counts.
- **An inline base64 asset is not a high-entropy blob.** A stylesheet that
  carries a sprite as `data:image/png;base64,...` drove the entropy check. The
  check now skips the payload of a data URI; a bare encoded string still fires.
- **A TCP client is not a reverse shell.** The reverse-connect rule matched
  `socket.socket(...)` next to `connect()` on its own, so any Python file that
  opened a connection reached medium. The socket now has to hand off to a shell
  (`dup2`, `subprocess`, `pty.spawn`, or `/bin/sh`). The rule still fires on the
  usual Python backdoor.
- **Release notes that quote a decoder call are prose.** The static-file rule
  matched `eval(base64_decode(...))` on its own. It now needs a PHP open tag in
  front, the same as the superglobal pattern.

## [0.2.1] - 2026-12-13

Two detection gaps closed. The ordinary uploaded shell now reaches HIGH on its
content alone, so `--fail-on high` catches it, and a shell whose filename has no
extension or an unknown one is read instead of skipped.

### Added

- A file with no extension, or with one the scanner does not know, is now read
  when its first 512 bytes hold `<?php`, `<?=`, or a `#!` line. A shell uploaded
  as `shell` used to be skipped as an unknown type and never scanned. An
  explicit `--ext` list still means exactly those types.

### Changed

- A request value that reaches an execution function directly now counts as
  HIGH on its own. `eval($_POST['c'])` and `system($_GET['c'])` score 66 and 64
  without any context signal, where they used to score 46 and 44 (medium).
  `--fail-on high` did not fail on the most common uploaded shell before this
  change. A clean WordPress 6.8.2 tree still reports nothing at HIGH.

## [0.2.0] - 2026-12-13

The exposed checker was a fixed list of paths with a table on the end. It can
now be pointed at paths of your own, survives a flaky server, and reports to
the same places the scanner does.

### Added

- **A wider catalogue.** 39 paths became 56, and each new family has its own
  validator: SSH and TLS private keys (header only, never the key material),
  AWS shared credentials (key id masked), npm and Composer registry tokens,
  Docker registry credentials, shell history, `.git/logs/HEAD`, Spring Boot
  Actuator endpoints, and Prometheus metrics.
- **`--path` and `--wordlist`.** Extra paths can be checked without editing the
  bundled catalogue. A wordlist is one path per line, optionally followed by a
  validator kind; a line without a kind gets the new `auto` validator, which
  runs every validator against the response and keeps the strongest match.
  Paths already in the catalogue are not requested twice.
- **`--retries N`.** A connection failure, a timeout, a `429`, or a `5xx` is
  tried again after a doubling wait, and a `Retry-After` header is honoured up
  to five seconds. A `404` or a `403` is never retried.
- **`--sarif`** writes SARIF 2.1.0 with one rule per checked path, so a
  code-scanning dashboard can ingest an exposure check.
- **`--baseline` and `--diff`.** A baseline records the exposures that are
  already known; a diff reports only paths that are new or whose confidence
  went up. The JSON carries `diff_applied` and `suppressed`.

### Changed

- The exposed JSON document now always carries `diff_applied` and
  `suppressed`, so the shape stays the same whether or not a diff ran.

## [0.1.2] - 2026-12-13

A pass over the findings from a realistic test site. The scanner saw the right
files but scored them for the wrong reasons in several places.

### Changed

- **Overlapping evidence is no longer summed in full.** Signals are grouped by
  line and rule family, and inside a group the heaviest rule counts completely
  while the others add 25%. A line like
  `eval(gzinflate(base64_decode(...)))` used to earn five full weights for one
  call and 89 points. A finding built only from context is now capped at medium
  and marked `[context-only]` in the table, JSON, and SARIF.
- **Access-log activity changes the order of the report.** A 2xx POST, or a 2xx
  request with a parameter such as `cmd` or `c`, adds 10 points and marks the
  file active. The access line now shows method and status, for example
  `POST 200 (3)`, and the JSON and SARIF carry the same data. A 404 or 403
  probe still adds nothing.
- **Control characters are visible instead of stripped.** One sanitiser is used
  for every text path and for JSON and SARIF excerpts. ESC, NUL, and other
  control bytes print as `\x1b`, `\x00`, and so on, so a hostile filename or
  excerpt cannot drive the terminal. Long excerpts are cut near 200 characters
  and the original byte count is kept in `excerpt_bytes`.

- **Commented-out code and documentation no longer score.** PHP comments are
  blanked before the rules and the heuristics run, and the blanking keeps every
  offset and line number. A docblock that quotes `system($_GET['cmd'])`, or a
  commented backup of old code, used to reach medium on the regex rule alone.
- **Sanitized input is not a taint flow.** `intval()`, `escapeshellarg()`,
  `basename()`, a hash, or an `(int)` cast produces a value that cannot carry a
  second command or leave its directory, so `system(intval($_GET['id']))` no
  longer reports 40 points. `filter_var` counts only with a validating or
  sanitizing filter.
- **Rule files are parsed with libyaml when the wheel provides it.**
  ``yaml.safe_load`` always uses the pure-Python loader, and the rule set is
  parsed on every start. Loading the bundled rules on this machine dropped
  from 0.41 s to 0.07 s; the Python fallback is unchanged on a host without
  libyaml.
- **Taint analysis returns early when the file has neither an input source nor
  a sink.** It used to run a regex per line even when the whole file contained
  neither, which is most templates. A 200-file corpus of small PHP files went
  from 14.4 ms to 12.9 ms per file here; on a fast machine the share of rule
  matching is smaller.

### Added

- **Request data is traced into process calls for JSP, ASPX, and CGI.** Each
  language gets the same line-based flow check PHP had, including one
  intermediate variable. The three sample shells now reach high on a neutral
  page path, with no help from a suspicious directory.
- **The PHP block inside a polyglot image is analysed.** When a JPEG, PNG, or
  GIF has a valid header and an embedded `<?php` block, the block is run through
  the PHP rules and heuristics and the line numbers are mapped back to the
  image file. `avatar.jpg` with `shell_exec` behind its header now reaches high.
- **`--fail-on low|medium|high`.** Choose the level that makes the run exit 1.
  The default stays `low`, so any finding fails; `exposed` maps `confirmed` to
  high, `likely` to medium, and `possible` to low.
- **JSP, ASPX, and CGI shells have rules of their own.** The PHP rules key off
  superglobals and PHP function names, so `Runtime.getRuntime().exec(...)`,
  `CreateObject("WScript.Shell")`, the China Chopper one-liner, and a CGI script
  passing `$q->param('cmd')` to the shell used to score nothing. Fifteen rules
  cover the request-to-process pair, the eval and reflection primitives, known
  panel markers, and a server page renamed to a static extension. JSP, JSPX,
  ASP, and ASPX now count as executable code in an upload directory.
- **`assert()` and the raw request line are traced.** `assert` was named in the
  rule files but missing from the heuristic sink list, so an assigned value
  reaching it scored nothing. `$_SERVER['QUERY_STRING']`, `REQUEST_URI`,
  `PHP_SELF`, and `PATH_INFO` are sources now, next to the `HTTP_*` headers.
- **CI runs the test suite on Windows.** ``windows-latest`` joins the matrix on
  3.9 and 3.13, next to Linux and macOS.
- **The package ships a `py.typed` marker.** The annotations were already
  enforced by `mypy --strict` in CI, but without the PEP 561 marker an editor
  or type checker in a project that depends on `shellsweep` ignored them.
  README now documents both the marker and how to run a newer rule set with
  `--rules` without upgrading the tool.
- **`hunt --list-rules`.** Prints the id, weight, type, and description of
  every rule that a run would load, and exits 0. It reads a `--rules`
  directory when one is given, so a custom set can be diffed against the
  bundled one without scanning a tree first.

### Fixed

- **A taint flow reports the sink line and both excerpts.** The PHP heuristic
  used to report the assignment line while quoting the call several lines
  below. The signal now carries the sink line plus `source_line` and
  `source_excerpt`, and verbose output shows both.
- **`.git/HEAD` and `.git/` are one finding.** A readable Git directory used to
  appear twice in the exposed report. The entries are merged into a single
  `Git repository exposed` result, with `.git/config` still reported on its own.
- **A variable is followed by name, not by prefix.** The old lookahead matched
  `$c` inside `$config`, so an input assigned to `$c` looked like it reached any
  later sink that mentioned a longer name with the same start.
- **RIFF containers are identified by subtype.** WAV, AVI, and WebP all begin
  with `RIFF`, and the sniffer called every one of them WebP; a sound file then
  disagreed with its own extension. TIFF signatures are recognised too.
- **A login session write is a hint, not a gate.** `$_SESSION['logged'] = 1` is
  what every hand-written login form does, so it is `shell.session_flag_write`
  at weight 8. The digest-compared-against-a-literal gate keeps its 26.
- **Rule validation covers flags, weight, `negate`, and entropy fields.** An
  unknown flag, a weight outside 0-100, `negate` on a regex rule, or a
  non-numeric `min_length` is an error at load instead of a rule that silently
  does something other than it says.
- **The SARIF base URI is absolute even when the root does not exist.**
  ``Path.resolve`` on Windows with Python 3.9 returns a relative path
  unchanged if neither it nor its parent exists, and ``as_uri`` then raises.
  ``os.path.abspath`` runs first. Windows CI found this.
- **Relative paths use forward slashes on every platform.** Findings came from
  ``os.path.relpath`` with the host separator, so a run on Windows wrote
  ``wp-content\\uploads\\x.php`` into JSON, SARIF, and baselines, and a
  baseline written on Linux never matched there. The path is normalised once,
  in the walker.
- **Permission checks are skipped where the platform has no POSIX modes.**
  Windows reports a synthetic ``st_mode`` for every file, so the world-writable
  and executable-bit rules would fire on ordinary files. They now run only on
  POSIX hosts, which is where the bits mean something.
- **A path catalogue with a syntax error exits 2 instead of raising.** The same
  gap the rule loader had: ``--paths`` pointed at a YAML file that did not
  parse raised ``yaml.YAMLError``, which the CLI does not catch. It is now a
  ``ValueError`` naming the file, which is what the `exposed` handler expects.
- **A payload appended past the first 8 KiB of a media file is found.** Only
  the head of a JPEG, GIF, or archive was read, so a shell added to the end of
  a real image - the shape an append-to-image upload produces - sat outside the
  read window and scored zero. The tail is read as well now; the middle, which
  holds pixel or compressed data, is still skipped.
- **A rule file with a syntax error exits 2 instead of raising.** A hand-edited
  YAML or JSON rule set that did not parse raised ``yaml.YAMLError``, which is
  not a ``ValueError`` and so escaped the CLI's handler: the operator got a
  traceback and the documented exit code was wrong. It is now a ``RuleError``
  naming the file, like every other rule-set mistake.

## [0.1.1] - 2026-12-10

A pass over the detection gaps and the failure modes that hid them. Several of
these were cases where the tool reported success while doing nothing, which is
the expensive kind of bug in a scanner.

### Fixed

- **A shell renamed to a media or archive extension is now found.** A PHP
  payload saved as `avatar.jpg` carries no image header, so the extension
  filter admitted it, the magic-byte comparison had nothing to compare, and the
  polyglot rule needs a valid header to fire. The file scored zero and never
  appeared in the report. PHP source in a media file is now looked for
  directly; a file that also has a real header is still reported once, by the
  polyglot check.
- **`type: entropy` rules are evaluated.** The loader accepted them and
  `rules_loaded` counted them, but the dispatch in `score_file` only reached
  regex and path rules, so an entropy rule ran on no file at all.
- **`type: magic` is rejected at load.** It was advertised in `RULE_TYPES` with
  no evaluator behind it, so it loaded cleanly and did nothing. Until there is
  an implementation the type is gone, and a rule that uses it fails with a
  message instead of a silent no-op.
- **`.user.ini` is scanned.** The walker never visited the one filename PHP
  reads for `auto_prepend_file`, so the bundled `shell.user_ini` rule could not
  fire. `css` and `svg`, which are served as text, are walked for the same
  reason.
- **A malformed baseline exits 2 instead of raising.** A baseline that was
  valid JSON but the wrong shape - truncated, or hand-edited - escaped as a
  `KeyError` or `TypeError` that the CLI does not catch, printing a traceback
  and breaking the documented exit codes.
- **SARIF locations are valid URIs.** `originalUriBaseIds` held `file://.` when
  the scan root was relative, which is what `hunt .` passes, and a path with a
  space was written into `artifactLocation.uri` raw. GitHub code scanning
  rejects the first and mis-resolves the second.
- **Unreadable paths appear in the JSON report.** Both summaries say "use
  --json for detail" about files the scan could not read; the hunt document did
  not carry that detail. The exposed report already did.

## [0.1.0] - 2026-12-10

First release. Both commands, the bundled rule set, and the scoring model
described below are in this version.

### Design decisions

- **Rules in YAML via PyYAML.** Rule files stay human-editable and reviewable in
  pull requests, which matters more than avoiding one dependency. PyYAML is the
  only runtime dependency; the `exposed` checker uses stdlib `urllib` so no HTTP
  client is pulled in.
- **Scoring instead of verdicts.** No single pattern flags a file. Every match
  contributes weight and the report shows the reasons, so a site owner can judge
  context rather than trust a binary label.
- **`hunt` is strictly read-only.** It never quarantines, rewrites, or deletes.
  Removing a shell is the operator's decision; a scanner that mutates a web root
  can destroy evidence or break a live site.
- **Numeric exit codes** (`0` clean, `1` findings, `2` error) so the tool drops
  into cron and CI without parsing output.
- **Tune against a clean corpus, not against the samples.** Raising detection is
  easy and staying usable is hard. Every weight change is measured against a
  legitimate WordPress tree as well: a rule that cannot tell a framework apart
  from a shell costs an operator more, in the noise it produces, than a missed
  sample costs them.
- **Execution sinks outrank file sinks.** Every framework reads a request
  parameter and hands it to `include` or `file_put_contents` somewhere.
  Treating that as equivalent to `eval` made whole CMS trees look compromised,
  so input reaching a file sink scores a fraction of input reaching an execution
  sink.
- **The PHP heuristics are scoped to PHP.** Taint flow and obfuscation look for
  superglobals, variable variables, and `chr()` chains, none of which mean
  anything in a bundled script: `$$t` is a variable variable in PHP and a
  minifier's name in JavaScript. Those passes run only on files carrying a PHP
  open tag. The entropy check is language neutral and still runs on every text
  file, which is how an injected blob in a script gets caught.
- **Checksum verification is kept separate from heuristics.** `--wordpress`
  reports a factual answer about core files; heuristics are guesses and are not
  allowed to borrow the confidence of the checksum result.

### Added

- `hunt`: file walker with size, type, exclude, and symlink handling, and a
  YAML/JSON rule engine that validates ids, types, and regular expressions on
  load.
- `hunt`: layered scoring over content rules, heuristics (taint flow,
  obfuscation, entropy), and file context (location, filename, permissions,
  magic bytes versus extension).
- `hunt`: WordPress core checksum verification against `api.wordpress.org`
  (`--wordpress`, `--wp-locale`).
- `hunt`: access-log correlation (`--access-log`) and baseline/diff runs
  (`--baseline`, `--diff`).
- `exposed`: sensitive-path catalogue with a per-path content validator, soft-404
  detection, and a rate-limited client that sends `GET` only.
- Reporters: colour terminal table, `--json`, and SARIF 2.1.0.
- CLI with stable exit codes, plus a GitHub Actions workflow running lint and
  tests on Python 3.9 through 3.13.
