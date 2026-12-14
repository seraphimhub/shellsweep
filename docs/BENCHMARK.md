# Benchmark method

This page records how the numbers in the README are produced, so a later run
can be compared with this one. The corpus itself stays outside the repository:
the samples are live malware and the legitimate trees belong to other projects.

Results below are the 0.4.0 run of 2026-12-14, seed `20261210`, dev fraction
0.7, without `--comparators`. The 0.3.1 run on the same corpus and seed is the
baseline in the before/after table. Corpus manifest (from the 0.3.1 run; the
corpus, labels, and split are unchanged):
`benchmarks/corpus-manifest-2026-12-14.json`, SHA256
`909cce6a0795605cf574578606f7c0103f6fdcbf24f796c7715330f639e46d0f`.
`tools/check_numbers.py` verifies the published figures against the two JSON
reports and the gate measurement.

## Sources

Git commits pin the four shell collections and the laravel and symfony trees.
SHA256 pins the wordpress, matomo, and phpmyadmin archives.

| Source | Kind | Pin |
| --- | --- | --- |
| tennc-webshell | git | `6b17eae4a0bc792f996a38ce32772e4db9c7c799` |
| blackarch-webshells | git | `e8e1a379c38240ec0db89f01be6175012d72a0e8` |
| johntroony-php-webshells | git | `226a15d0684e2f893caed0b94fbbf0037b89adea` |
| landgrey-bypass | git | `a7057c5c54e03c9f2a1afe0b5546ef14b8e81bc6` |
| wordpress 6.8.2 | tar.gz | `d85a72e392bfe866816b3c2ebc6a44699072aa50cc3a620f1c4ed2f13b645e2b` |
| matomo 6.0.0 | tar.gz | `9ac196f8ee12e261c251daf49dd1c64417197bbd18283280698a3fcca73541f0` |
| phpMyAdmin 5.2.3 | tar.gz | `12ba1c425fa4071abbd4e7668c9ebdeac0b0755a467a6d6d5026122bb47c102b` |
| laravel/framework | git | `7129f8a374a0fa604800440050edb827a3d9113e` |
| symfony | git | `e3dca25ba97618da33820190af2402b7c518e6ba` |

The WordPress tree carries the four plugins the release bundle ships. Their
files are checked against the plugin zips, not the core checksums.

## What enters the set

Both corpora go through the same collection steps.

- Directories the walker prunes (`.git`, `vendor`, `node_modules`, caches) are
  skipped.
- Files over 2 MiB and empty files are skipped.
- The language comes from the suffix, then the source subfolder, then the first
  bytes. A source extension is a claim: a `.php` file that holds classic ASP,
  JSP, or a Perl script is classified by its content and joins the non-PHP set.
  A file with no known suffix is kept when the walker would sniff it, which
  means a PHP open tag or a shebang in the first 512 bytes.
- A PHP open tag may be short: `<?php`, `<?=`, and `<?` followed by whitespace
  or code count. `<?xml` is not PHP. The closing `?>` is not required.
- A file must look like code in its language. Screenshots, archives, and prose
  that sit in a shell collection do not become labels.
- A file whose first bytes are an image or archive header is a shell only when
  it carries a tag that starts code for its language. Inside a container the tag
  must be `<?php`, `<?=`, or `<?` followed by whitespace or a variable, because
  a random `<?` is common in binary data. This run rejects 11 such files; the
  manifest lists each one with its header type and reason.
- Deduplication removes exact byte duplicates only. A re-encoded copy of the
  same shell stays. The LandGrey collection is kept out of the shared dedup,
  because its samples are deliberate copies with small edits.

Result: 1102 shell samples from 2333 files seen, and 38563 clean files from
48275 seen.

## Labels

A sample is independent when the source names its family: a banner in the file,
or a repository or subfolder name. Files that only the scanner's own heuristic
calls a shell keep a separate bucket. That bucket is circular, so its recall
measures agreement with the scanner, not detection.

The `upfile` label is weak: the name comes from a folder, not from a banner. Its
holdout row and the row without it are both reported.

## Split

The split is by source subfolder (`repo/folder`) and by clean project, never by
file and never by family. One family can sit on both sides. With the seed
above, the holdout takes whole groups and the clean side keeps two projects.

The holdout has 86 PHP shells. 52 of them (60%) come from one group,
`blackarch-webshells/php`; the clean holdout is matomo plus laravel. That is a
narrow base, and the confidence interval is wide.

Independence caveat (0.4.0): the clean holdout is **not** a fully independent
sample. False-positive patterns from Laravel were inspected while the rules
in this release were being tuned (for example the `bin/*.sh` and
extensionless shebang findings), and Laravel sits on the holdout side, so its
FP rate understates the rate on unseen code. The headline FP figures for
0.4.0 are therefore the fresh-clean projects in the next section, which were
downloaded after tuning and never used to adjust a rule.

## Metrics

- Content score: the scanner score with the location, filename, permission, and
  magic-byte checks disabled. This is the primary figure.
- FP rate: flagged clean files divided by all clean files in the split. It does
  not depend on the shell count, so it is the main measure.
- Precision: true positives divided by all flagged files in the split. It
  depends on the shell-to-clean ratio, about 1:137 here. Do not compare it
  across corpora with a different mix.
- A zero count gets a one-sided 95% upper bound from the rule of three
  (3/n), not a claim of zero.

## Results

These tables are the 0.4.0 run (2026-12-14, seed `20261210`). The run at the
top of this page recorded 0.3.0/0.3.1; where the two differ, the before/after
table at the end of this section is the comparison.

Holdout, content score:

| Threshold | Recall | Clean flagged | FP rate |
| --- | --- | --- | --- |
| ≥25 | 77/86 = 89.5% | 9/11752 | 0.08% |
| ≥40 | 67/86 = 77.9% | 0/11752 | 0.00% |
| ≥60 | 61/86 = 70.9% | 0/11752 | 0.00% |

Dev, content score: 190/201 = 94.5% at ≥25 with 21/26811 flagged (0.08%);
181/201 = 90.0% at ≥40 with 0/26811 flagged; 162/201 = 80.6% at ≥60 with
0/26811 flagged.

All kept samples:

| Bucket | Samples | ≥25 | ≥40 | ≥60 |
| --- | --- | --- | --- | --- |
| Independent PHP | 287 | 267 (93.0%) | 248 (86.4%) | 223 (77.7%) |
| Heuristic-only labels | 371 | 234 (63.1%) | 178 (48.0%) | 127 (34.2%) |
| Non-PHP | 426 | 210 (49.3%) | 126 (29.6%) | 90 (21.1%) |
| LandGrey bypass set | 18 | 4 (22.2%) | 3 (16.7%) | 0 |
| All kept | 1102 | 715 (64.9%) | 555 (50.4%) | 440 (39.9%) |

Holdout misses at ≥25, by family: upfile 6, r57 1, c99 1, wso 1 (9 total).
All other holdout families are fully recalled at ≥25 (b374k 3/3, godzilla
4/4, phpspy 3/3). Per-family figures at ≥40/≥60 are not in the harness report
and are not claimed here.

Clean side, all 38563 files: 30 flagged at ≥25 (0.08%), 0 at ≥40, and 0 at
≥60.

Before/after, content score, same corpus and seed:

| Split | Measure | 0.3.1 | 0.4.0 |
| --- | --- | --- | --- |
| dev | recall ≥25 | 193/201 = 96.0% | 190/201 = 94.5% |
| dev | clean flagged ≥25 | 99/26811 | 21/26811 |
| dev | clean flagged ≥40 | 15/26811 | 0/26811 |
| dev | clean flagged ≥60 | 2/26811 | 0/26811 |
| holdout | recall ≥25 | 77/86 = 89.5% | 77/86 = 89.5% |
| holdout | clean flagged ≥25 | 33/11752 | 9/11752 |
| holdout | clean flagged ≥40 | 9/11752 | 0/11752 |
| holdout | clean flagged ≥60 | 0/11752 | 0/11752 |

The dev recall cost at ≥25 is 1.5 percentage points (three files). It is
accepted deliberately: those files scored only from a quoted-string `eval()`
or a same-name method call, and the clean dev count at ≥25 falls from 99 to
21. The FP gate in CI is a tripwire on WordPress core, not a substitute for
this table, and WordPress was part of the tuning corpus, so the gate is not
an independent sample.

## Comparison with ClamAV

ClamAV 1.4.7 with signature database 28210 was installed on the machine that
ran the benchmark, so the comparison ran instead of being skipped. The harness
wrote the same 39665 paths to a file list and read the `FOUND` lines.

| Set | Scanned | ClamAV flagged |
| --- | --- | --- |
| Main PHP shells | 658 | 237 (36.0%) |
| Non-PHP shells | 436 | 93 (21.3%) |
| LandGrey bypass samples | 18 | 0 |
| All shells | 1102 | 330 (29.9%) |
| Clean files | 38563 | 0 |

The clean count is zero events, so its 95% upper bound is 0.008% by the rule of
three. ClamAV was not tuned for this corpus and these counts are not a quality
ranking of the two tools; they show how much of the corpus carries a signature.

`maldet` was not installed and is reported as skipped. `yara` was installed, but
the harness has no corpus recipe for it, so it is skipped with that reason.

## Context signal

The corpus is a set of downloads. It has no site layout, no neighbouring pages,
and no deployment paths, so location-aware rules cannot be measured here. The
tables use the content score. On this corpus the full score with context keeps
holdout recall the same and flags 28 more clean holdout files at ≥25.

## Before and after the label rules

The corpus filter changed after the first run of the day. Each run used the same
sources and seed; only the label code changed.

| Run | Change | Samples | Dev recall | Holdout recall | FP rate |
| --- | --- | --- | --- | --- | --- |
| 1 | first run | 1094 | 192/202 = 95.0% | 77/86 = 89.5% | 31/11667 = 0.27% |
| 2 | walker sniff for extensionless files, image rule | 1086 | 194/201 = 96.5% | 77/86 = 89.5% | 33/11752 = 0.28% |
| 3 | short PHP tag, content-based language | 1102 | 193/201 = 96.0% | 77/86 = 89.5% | 33/11752 = 0.28% |

Run 3 adds 16 files: 14 `.php` files that hold another language or a short tag,
and 2 image polyglots with an echo tag. Run 2 rejected 8 image-only files; run 3
accepts 2 of those as polyglots and still rejects 11 images that carry no code
tag. The dev recall moved by one file between runs 2 and 3, and the holdout
composition returned to the run 2 groups. The rule is outcome-blind: it reads
names and bytes only, never a score.

Why the change: run 1 counted a JPEG with a complete `<?php ... ?>` inside it as
a shell and missed a `.php` file whose only tag was short, even though the
scanner reads both. A label rule that depends on `?>` or on the extension does
not describe the corpus.

## Fresh clean corpus (measured once, never tuned on)

Two official releases that played no part in rule tuning were measured once
with the 0.4.0 scanner (`scan` at the thresholds below; no rule, weight, or
threshold was changed afterwards):

| Project | Source | SHA256 of archive | Scanned | ≥25 | ≥40 | ≥60 |
| --- | --- | --- | --- | --- | --- | --- |
| Nextcloud 30.0.0 | download.nextcloud.com | `18d7a80957bb53e94fb04492f6b5213434dda3e9da12d9f789997687c8564e60` | 21471 | 98 (0.46%) | 1 | 0 |
| Drupal 11.1.0 | ftp.drupal.org | `1c4e256edcffdea036faff6d6e339efbacbdfabc89d9010dec536ba7a32d53f3` | 15772 | 9 (0.06%) | 0 | 0 |

Nextcloud is noisier at ≥25 than the tuning corpus (0.46% vs 0.08% on dev);
that is reported as measured. Combined, the two fresh projects flag
**107/37243 at ≥25 (0.29%), 1 at ≥40, and 0 at ≥60**. At ≥40 both projects
are effectively clean. These trees are not part of the dev/holdout split and
must not be used to tune the next change without being replaced by a new
fresh set.

Nextcloud FP categories at ≥25 (limitation of this release, measured on the
candidate; no rule was changed in response): 83 of the 98 findings carry only
the `context.code_in_untrusted_dir` signal. All 85 in that family sit under
`apps/files/`, where the second path component is literally named `files` —
one of the untrusted directory names — so ordinary PHP of the bundled Files
app is flagged by location alone (score 30, or 38 with an additional
dynamic-include signal in 2 files). The next group is documentation: 10
files under `core/doc/.../*.rst.txt` score 34 on `shell.php_in_static_file`
because the administrator docs quote PHP snippets. The remaining findings
are individual content signals in `updater/updater.phar` (51, the only ≥40
finding), one `assert`/`eval` file, and one command-execution-plus-decoder
file. In short: on Nextcloud the ≥25 rate is dominated by one directory name
colliding with a bundled app, not by content rules — operators of such a
tree should expect that class of finding and judge it by the reason shown.

Before/after on the same fresh trees, public 0.3.1 vs candidate 0.4.0
(measured with each version's own scanner; 0.3.1 has no archive-member
scanning, so its counts cover files as they sit on disk):

| Project | ≥25: 0.3.1 → 0.4.0 | ≥40: 0.3.1 → 0.4.0 | ≥60 |
| --- | --- | --- | --- |
| Nextcloud 30.0.0 (21471 scanned) | 104 → 98 | 2 → 1 | 0 → 0 |
| Drupal 11.1.0 (15772 scanned) | 7 → 9 | 0 → 0 | 0 → 0 |
| Combined (37243 scanned) | 111/37243 → 107/37243 | 2 → 1 | 0 → 0 |

The fresh trees therefore move only slightly between releases (111 to 107 at
≥25 combined), unlike the tuning corpus, where the same fixes move dev from
99 to 21. Drupal goes the other way by two files. Both directions are
reported as measured; no rule was adjusted on these trees.

## False-positive gate in CI

The `fp-gate` job in `.github/workflows/ci.yml` downloads the official
WordPress 6.8.2 tarball, checks its pinned SHA256, extracts it, and runs
`tools/fp_gate.py` on the tree with `--max 3`. The limit is not a guess: a run of
the candidate scanner on that exact tarball (core only, no added plugins)
reported **3 finding(s) at ≥25 in 3,183 scanned files**. Those three are
`wp-includes/Text/Diff/Engine/shell.php` (37), `wp-includes/ID3/getid3.php`
(30), and `wp-includes/sodium_compat/autoload.php` (30). The job writes the
paths to `fp.json` and fails when the count rises above three, so a content
change that makes a clean core tree noisier is caught on every pull request. It
runs in about a minute and needs no corpus store or signature database. The
benchmark corpus tree carries four extra plugins and scans more files; it is
not the tree the gate measures, and the two counts are not interchangeable.

Reproduce the measurement locally:

```bash
PYTHONPATH=src python tools/fp_gate.py /path/to/wordpress-6.8.2 --max 3
```

ClamAV is not part of the gate: its database changes independently of the
scanner, so a signature update could fail a build for a reason unrelated to the
change under review.

Failure modes are kept distinct. The download step uses `curl --retry 3` and
fails the job on a network or HTTP error before the gate runs; `sha256sum -c`
likewise fails on a corrupted or substituted tarball. Only after a verified
download does `fp_gate.py` run, and its exit 1 (count above `--max 3`) is the
sole false-positive failure. A red download step therefore means “could not
fetch the corpus”, never “too many findings”, and the job should be re-run
rather than treated as a rule regression.

## Reproduce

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

The run takes about two hours on one core, most of it in ClamAV, and needs
network access for the WordPress core checks. Without `--comparators` it takes
about 25 minutes. The manifest is deterministic for the same inputs and seed. It
records the source hash of every sample.
