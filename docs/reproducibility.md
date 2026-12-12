# Reproducibility Package (M32)

Every JSON report in `reports/` can be regenerated from the repository with one
command, and every regenerated report is checked against a committed manifest.
This is the artifact-evaluation entry point for the research release.

## Reproduce everything

```bash
python -m pip install -r requirements-dev.txt
python -m evaluation.reproduce --check
```

The command:

1. Hashes every dataset, conformance fixture, protocol schema, and example
   policy listed in the manifest and fails if any input changed.
2. Runs each report generator with the exact arguments recorded in the
   manifest, in a temporary directory, with that generator's own `--check`
   gate enabled.
3. Compares each regenerated report, and each committed report, with the
   manifest digest.
4. Prints a JSON summary and exits non-zero on any mismatch.

To keep the regenerated files for inspection:

```bash
python -m evaluation.reproduce --output-dir /tmp/regenerated
```

To check only the committed files, without running anything (useful in a
review or on a slow machine):

```bash
python -m evaluation.reproduce --verify-only
```

## The manifest

`reports/MANIFEST.json` contains no timestamps or machine details, so it is
itself reproducible. It records:

- `inputs`: byte length and SHA-256 of each source file a report depends on.
- `artifacts`: for each report, its path, the generating command, its
  determinism class, and either a canonical digest or the keys it must have.
- `package_version`: the `pyproject.toml` version the manifest was built at.

The canonical digest is SHA-256 over the report serialized as JSON with sorted
keys, compact separators, UTF-8, and declared volatile fields removed. Key
order and whitespace therefore do not affect it; any change to a value does.

## Determinism classes

| Report | Class | What is checked |
|---|---|---|
| `governancebench.json` | deterministic | everything except `systems.*.mean_overhead_ms` |
| `failure-taxonomy.json` | deterministic | full report |
| `model-assurance.json` | deterministic | full report (seed 20260809, 1,000 traces) |
| `m28-assurance.json` | deterministic | full report (seed 20260826, 128 property traces, 32 fuzz cases) |
| `m29-benchmark.json` | deterministic | full report |
| `m30-red-team.json` | deterministic | full report |
| `performance.json` | environment | required keys only |

Timing values depend on the machine, the Python version, and load. They are
reported as local sanity checks, never as cross-machine claims, and are
excluded from digests. All other values are produced from fixed seeds and
hand-labeled data and must match exactly on any supported Python (3.10 to
3.12 in CI).

## Changing a report or dataset

If a change to the implementation, a dataset, or a fixture is intended to
change published evidence:

```bash
python -m evaluation.reproduce --update
git diff reports/
```

`--update` regenerates every report in place and rewrites the manifest. Review
the diff, explain the evidence change in the pull request, and commit both the
reports and the manifest. Timing fields will also change; that is expected.

To publish a new report, add an `Artifact` entry to `ARTIFACTS` in
`evaluation/reproduce.py` (and any new input to `INPUT_FILES`), then run
`--update`. The verifier fails if a JSON file in `reports/` has no manifest
entry, so evidence cannot be added silently.

## Boundaries

- The package proves that the committed evidence is what the committed code
  and data produce. It does not prove that the labels are correct; see the
  labeling protocol in the [datasheet](datasheet-governancebench.md).
- Only the standard library is needed to regenerate reports; pytest is needed
  only for the test suite.
- No artifact is signed. Signed releases and build provenance are Phase 7
  work.
