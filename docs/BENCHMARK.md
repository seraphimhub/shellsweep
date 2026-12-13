# Benchmark method

This page records how the numbers in the README are produced, so a later run
can be compared with this one. The corpus itself stays outside the repository:
the samples are live malware and the legitimate trees belong to other projects.

Run of 2026-12-14, shellsweep 0.3.0, seed `20261210`, dev fraction 0.7.
Manifest: `benchmarks/corpus-manifest-2026-12-14.json`, SHA256
`c6dd01bf00f147f20fbc5904bcd39238d36cea1e89370539d72dce5da7bb37b4`.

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
- The language comes from the suffix, then the source subfolder, then the
  first bytes. A file with no known suffix is kept when the walker would sniff
  it, which means a PHP open tag or a shebang in the first 512 bytes.
- A file must look like code in its language. Screenshots, archives, and prose
  that sit in a shell collection do not become labels.
- One label rule applies to every sample before any score is computed: a file
  whose first bytes are an image or archive header, and that holds no complete
  code block for its declared language, is not a shell. This run rejects 8
  such files. The manifest lists each one with its header type and reason.
- Deduplication removes exact byte duplicates only. A re-encoded copy of the
  same shell stays. The LandGrey collection is kept out of the shared dedup,
  because its samples are deliberate copies with small edits.

Result: 1086 shell samples from 2333 files seen, and 38563 clean files from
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

Holdout, content score:

| Threshold | Recall | Clean flagged | FP rate |
| --- | --- | --- | --- |
| ≥25 | 77/86 = 89.5% | 33/11752 | 0.28% |
| ≥40 | 67/86 = 77.9% | 9/11752 | 0.08% |
| ≥60 | 62/86 = 72.1% | 0/11752 | at most 0.026% |

All kept samples:

| Bucket | Samples | ≥25 | ≥40 | ≥60 |
| --- | --- | --- | --- | --- |
| Independent PHP | 287 | 271 (94.4%) | 251 (87.5%) | 229 (79.8%) |
| Heuristic-only labels | 368 | 239 (64.9%) | 185 (50.3%) | 131 (35.6%) |
| Non-PHP | 413 | 209 (50.6%) | 125 (30.3%) | 79 (19.1%) |
| LandGrey bypass set | 18 | 4 (22.2%) | 3 (16.7%) | 0 |
| All kept | 1086 | 723 (66.6%) | 564 (51.9%) | 439 (40.4%) |

Holdout recall by family:

| Family | ≥25 | ≥40 | ≥60 |
| --- | --- | --- | --- |
| b374k | 3/3 | 2/3 | 1/3 |
| c99 | 21/22 | 21/22 | 20/22 |
| godzilla | 4/4 | 0/4 | 0/4 |
| phpspy | 3/3 | 3/3 | 3/3 |
| r57 | 11/12 | 10/12 | 10/12 |
| upfile | 30/36 | 26/36 | 24/36 |
| wso | 5/6 | 5/6 | 4/6 |
| All without upfile | 47/50 = 94.0% | 41/50 = 82.0% | 38/50 = 76.0% |

Godzilla reaches ≥25 with all four files, but all four land between 25 and 39,
so the family drops to 0/4 at ≥40.

Clean side, all 38563 files: 132 flagged at ≥25 (0.34%), 24 at ≥40 (0.06%), and
2 at ≥60 (0.005%).

## Context signal

The corpus is a set of downloads. It has no site layout, no neighbouring pages,
and no deployment paths, so location-aware rules cannot be measured here. The
tables use the content score. On this corpus the full score with context keeps
holdout recall the same and flags 28 more clean holdout files at ≥25.

## Before and after the label fix

The first run of the day labelled 1094 samples. It read an extensionless PHP
shell as unscannable, and it counted eight image-only files as shells. The
corrected run labels 1086. Dev recall moved from 192/202 to 194/201, holdout
recall stayed at 77/86, and the clean set grew by 192 files that the walker
sniffs. Treat the earlier table in the repository history as superseded.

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
  --manifest "$CORPUS/manifest.json" --out "$CORPUS/report.json"
```

The run takes about 25 minutes on one core and needs network access for the
WordPress core checks. The manifest is deterministic for the same inputs and
seed. It records the source hash of every sample.
