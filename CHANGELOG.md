# Changelog

Notable changes to shellsweep. Format loosely follows Keep a Changelog.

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
