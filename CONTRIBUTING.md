# Contributing

This is early-stage research. Contributions, critiques, and benchmark scenarios are welcome.

## Ground rules

- **Theory is frozen at Foundations v1.** Changes to `spec/foundations.md` are admissible only with one of: a failed test the current semantics cannot express, an ambiguous semantics found during implementation, or concrete reviewer evidence. Record any change in the foundations change log with its justification.
- **The benchmark stays runtime-agnostic.** Anything in `governancebench/` must not import from `governance/`. Scenarios reference capabilities, actors, and rules abstractly.
- **Every milestone has a test.** New implementation work lands with acceptance tests, following the milestone plan in `spec/implementation-spec.md`.

## Development

```bash
python -m pip install -r requirements-dev.txt
python -m ruff check .
python -m mypy
python -m coverage run -m pytest -q
python -m coverage report
python -m evaluation.reproduce --check
```

CI runs the same checks. `ruff`, `mypy` and `coverage` are configured in
`pyproject.toml`; the coverage gate fails below 80% branch coverage of the
`governance`, `governancebench`, `evaluation` and `conformance` packages.

If your change is meant to alter published evidence or a dataset, run
`python -m evaluation.reproduce --update` and commit the regenerated reports
and `reports/MANIFEST.json` together. See `docs/reproducibility.md`.

## Adding a GovernanceBench scenario

Use the schema in `governancebench/schema.py` and validate the dataset with
`python -m evaluation.run_benchmark --check`. Each scenario needs a stable id,
one of the ten declared categories, abstract rule definitions, actors with
explicit intrinsic capabilities where relevant, optional setup (delegations or
prior state), and a trace whose steps carry the expected decision, expected
escalation role where applicable, and the rule each tests. New scenarios should
be hand-labeled from the state immediately before each step, include a boundary
or positive counterpart where practical, and record revocation, expiry,
approval, and context transitions as next-check effects. The v0.2 corpus
requires at least three scenarios per category. The benchmark package must
remain independent of `governance/`; reference-specific adapters belong in
`evaluation/`.
