# Reproducible reports

Regenerate and verify every report in this directory with one command:

```bash
python -m evaluation.reproduce --check
```

`MANIFEST.json` pins the SHA-256 of every input dataset and fixture and a
canonical digest of every report, excluding machine-dependent timing fields.
See [`docs/reproducibility.md`](../docs/reproducibility.md).

| Report | Generator | Milestone |
|---|---|---|
| `governancebench.json` | `python -m evaluation.run_benchmark` | M10/M12 |
| `failure-taxonomy.json` | `python -m evaluation.failure_harness` | M11 |
| `performance.json` | `python -m evaluation.performance --iterations 250` | M16 |
| `model-assurance.json` | `python -m evaluation.model_assurance` | M19 |
| `m28-assurance.json` | `python -m evaluation.m28_assurance` | M28 |
| `m29-benchmark.json` | `python -m evaluation.m29_benchmark` | M29 |
| `m30-red-team.json` | `python -m evaluation.m30_red_team` | M30 |

Each generator accepts `--check` to enforce its own pass criteria and
`--output` to write somewhere else.

`governancebench.json` contains the 30-scenario, 39-step
reference-versus-static-baseline comparison. Per-decision overhead is measured
on the local runner and is therefore informative rather than a cross-machine
performance claim.
`failure-taxonomy.json` records the injected failure, decision, execution
containment, and human-readable log for each M11 case.

`performance.json` records a local decision-overhead measurement. It is a
release sanity check, not a cross-machine performance claim.
`model-assurance.json` holds the seeded 1,000-trace finite-state oracle run;
`m28-assurance.json` the property, fuzz, mutation, clock, and crash-injection
evidence; `m29-benchmark.json` the operational corpus results for both
external adapter contracts; and `m30-red-team.json` the seven red-team cases.
