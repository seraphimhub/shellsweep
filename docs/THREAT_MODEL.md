# Threat model

This page states what shellsweep is meant to defend, what it assumes, and where
it stops. It describes the scanner, not a site. A clean result is evidence, not
a proof.

## Assets

- A web tree that should contain only the code its owner deployed.
- The integrity of the report: a finding must point at a real file, and a clean
  run must not be read as a guarantee.
- The machine that runs the scan. The tool only reads files; it never executes,
  loads, or serves a sample.

## Adversary

An attacker who can write a file into the tree, by upload, a vulnerable plugin,
a stolen admin session, or a supply-chain package. The attacker wants a file
that runs commands, reads or writes data, or keeps access. They control its
bytes, its name, and the folder it lands in. They may know that scanners look
for common shell patterns.

The adversary cannot rewrite the rules, the scanner binary, or the report after
the scan, and cannot change the file between the walk and the read. A run on a
live site has a race there; a scan of a copy does not.

## Trust boundary

Inputs the tool does not trust: every byte of every scanned file, including
names, headers, symlinks, and permissions. Inputs the tool trusts: its own rule
files, its baseline, the local clock, and the WordPress checksum service over
TLS. A compromised rule file or a spoofed checksum answer is outside the model.

The `--wordpress` check needs `api.wordpress.org`. If the network is down, the
scan still runs and the core comparison is reported as unavailable.

## What the scanner assumes

- Shells leave traces: dangerous calls, superglobals near a sink, decoders, and
  obfuscation. A shell with none of these can pass.
- A file's extension and folder add context but cannot prove intent. A shell in
  `uploads/` is suspicious; a shell in a theme folder is not less dangerous.
- A legitimate framework does call `exec`, `eval`, and deserialisation. The
  rules must keep such a tree below medium, which costs recall at the margin.
- Comments in PHP are not code. A quoted payload in a comment is ignored there.
  Other languages are not commented out.
- Media and archive files are read at their edges only, and archive members are
  not opened.

## Failure modes

- False negative: an obfuscated or split payload scores below the threshold.
  This is the main risk. The benchmark reports recall at three thresholds so the
  margin is visible.
- False positive: a framework primitive looks like a shell. FP rate is the main
  benchmark measure, because precision depends on how many shells a corpus
  happens to hold.
- Blind spot: a payload in the middle of a large image, inside a zip, behind a
  helper function, or after more than six lines of variable flow.
- Misread context: a file in a writable directory is scored higher. On a tree
  with unusual permissions this adds noise.
- Stale baseline: an accepted finding stays accepted. A baseline is a decision
  by the operator, not a judgement by the tool.

## Non-goals

- No deobfuscation. Decoders are flagged; their output is not analysed.
- No proof of compromise. The tool finds files that look like shells.
- No live response, quarantine, or removal. It reports; the operator decides.
- No web crawl. `exposed` checks a fixed catalogue plus operator-supplied paths.
- No defence against an attacker who controls the scanner, the rules, or the
  report after the run.

## Report integrity

A finding names the path, the score, and the matched rules with the line and a
short excerpt. SARIF output is checked against the 2.1.0 schema in tests. Exit
codes are stable for CI: 0 clean, 1 at or above `--fail-on`, 2 usage or runtime
error. A scan that could not read a file says so; it does not report that file
as clean.

## Handling samples

The benchmark corpus is real malware and stays outside the repository. The
harness reads bytes, decodes with errors replaced, and never executes a sample.
Fixtures under `tests/fixtures/` are synthetic look-alikes. A collected sample
must not be committed, pasted into an issue, or attached to a report.
