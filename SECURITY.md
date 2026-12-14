# Security policy

## Supported versions

Only the latest release line receives fixes.

| Version | Supported |
| ------- | --------- |
| 0.4.x   | yes       |
| 0.3.x   | no        |
| 0.2.x   | no        |
| 0.1.x   | no        |

## Reporting a vulnerability

Report privately through GitHub's private vulnerability reporting on this
repository: open the **Security** tab and choose **Report a vulnerability**.
That opens a private advisory that only the maintainers can see. The direct
link is <https://github.com/seraphimhub/shellsweep/security/advisories/new>.

Please do not open a public issue for anything that could be exploited before a
fix ships.

## What to include

- the version (`shellsweep --version`) and how it was installed,
- the command you ran, and the smallest input that reproduces the problem,
- what you expected and what happened instead,
- whether this is a crash, a wrong result, or a way for a scanned file to
  affect the scanner itself.

## Scope notes

Shellsweep reads untrusted files, so the interesting failure modes are the ones
where reading a hostile file harms the scanner: terminal escape sequences
leaking into report output, a pattern that backtracks catastrophically, or
memory exhaustion on a crafted file. Reports in those areas are welcome and are
treated as bugs.

Findings are heuristic. A sample that is not detected is a detection gap rather
than a vulnerability, and belongs in a regular issue with the sample's shape
described (do not attach live malware; see `CONTRIBUTING.md`).

The scanner never executes the files it reads and never writes to the tree it
scans.

## Disclosure

We aim to acknowledge a report within seven days and to ship a fix or a
mitigation in the next release. Credit is given in the changelog unless you ask
otherwise.
