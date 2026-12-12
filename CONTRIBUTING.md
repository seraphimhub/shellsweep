# Contributing

## Development setup

Python 3.9 or newer.

```bash
python -m venv .venv
. .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
shellsweep --version
```

Then run what CI runs:

```bash
ruff check .
ruff format --check .
mypy src/
pytest -q
```

Coverage must stay at or above 90% for the core packages:

```bash
pytest -q \
  --cov=shellsweep.hunt \
  --cov=shellsweep.exposed \
  --cov=shellsweep.report \
  --cov-fail-under=90
```

## Adding a detection rule

Rules are data, not code: YAML (or JSON) files under `src/shellsweep/rules/`,
and one file can hold several rules. Every rule needs an `id`, a `description`
and a `weight`, plus one of three types: `regex` with `patterns` (optionally
narrowed with `file_types` and `flags`), `path` for a glob over the relative
path, or `entropy` with `threshold` and `min_length` for a high-entropy token.

Weights are summed and capped at 100; overlapping signals on the same line and
rule family are discounted, as described in `README.md`. A file is reported at
`medium` from 25 and `high` from 60.

```yaml
version: 1
rules:
  - id: php.example_signal
    description: one line saying what this catches
    weight: 30
    file_types: [php]
    patterns:
      - "some\\.regex\\(\\s*\\$_"
```

Keep the weight proportional: a signal that on its own identifies a shell earns
more than one that only adds context.

Two rules of thumb before opening a pull request:

1. **Every new rule needs two tests** in `tests/test_rules.py`: one shape the
   rule must match, and one piece of ordinary framework code it must not. False
   positives on a stock WordPress, Joomla or Drupal tree are regressions; the
   tests in that file name the real code they were taken from.
2. **Lowering a weight or softening a pattern needs evidence** in the pull
   request description, naming the file that triggered it.

Synthetic corpora live in `tests/fixtures/suspicious` and
`tests/fixtures/clean`; extend them when a rule needs a shape the current files
do not cover. Do not commit live malware, captured shells, or real site
content - write a synthetic file that keeps the structure and loses the
payload.

## Commits and review

- One change per commit, together with the tests for it.
- Leave `ruff`, `mypy` and `pytest` green on every commit.
- Code, comments, documentation and commit messages are in English.
