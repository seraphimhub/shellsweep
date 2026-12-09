# Changelog

Notable changes to shellsweep. Format loosely follows Keep a Changelog.

## [Unreleased]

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

### Added

- Project scaffold: src layout, packaging metadata, CI workflow.
