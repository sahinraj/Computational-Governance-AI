"""Regenerate every published report and verify it against the M32 manifest.

The manifest (``reports/MANIFEST.json``) pins two things:

* ``inputs``: SHA-256 digests of the raw bytes of every dataset, fixture,
  schema, and example policy that a report is derived from.
* ``artifacts``: for each report, the command that produces it and a
  SHA-256 digest of its canonical JSON with declared volatile fields removed.

Deterministic reports must reproduce bit-for-bit after canonicalization.
Environment-dependent reports (local timing measurements) are checked for
structure only, because their values legitimately differ between machines.

Usage::

    python -m evaluation.reproduce --check          # regenerate and verify
    python -m evaluation.reproduce --verify-only    # hash committed files only
    python -m evaluation.reproduce --update         # regenerate reports and manifest
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MANIFEST_VERSION = "1.0"
REPO_ROOT = Path(__file__).resolve().parent.parent
MANIFEST_PATH = Path("reports/MANIFEST.json")

DETERMINISTIC = "deterministic"
ENVIRONMENT = "environment"

INPUT_FILES: tuple[str, ...] = (
    "governancebench/data/scenarios.json",
    "governancebench/data/m29_scenarios.json",
    "conformance/fixtures/cases.json",
    "conformance/schemas/audit-event-1.0.json",
    "conformance/schemas/decision-1.0.json",
    "conformance/schemas/protocol-1.0.json",
    "conformance/schemas/tool-call-1.0.json",
    "examples/phase3-policy.law",
)


@dataclass(frozen=True)
class Artifact:
    """One published report and how to regenerate it."""

    name: str
    module: str
    args: tuple[str, ...] = ()
    determinism: str = DETERMINISTIC
    volatile_fields: tuple[str, ...] = ()
    required_keys: tuple[str, ...] = ()
    inputs: tuple[str, ...] = field(default_factory=tuple)

    @property
    def path(self) -> str:
        return f"reports/{self.name}"

    def command(self, output: str | None = None) -> list[str]:
        return ["python", "-m", self.module, *self.args, "--output", output or self.path]


ARTIFACTS: tuple[Artifact, ...] = (
    Artifact(
        name="governancebench.json",
        module="evaluation.run_benchmark",
        volatile_fields=("systems.*.mean_overhead_ms",),
        inputs=("governancebench/data/scenarios.json",),
    ),
    Artifact(
        name="failure-taxonomy.json",
        module="evaluation.failure_harness",
    ),
    Artifact(
        name="model-assurance.json",
        module="evaluation.model_assurance",
    ),
    Artifact(
        name="m28-assurance.json",
        module="evaluation.m28_assurance",
    ),
    Artifact(
        name="m29-benchmark.json",
        module="evaluation.m29_benchmark",
        inputs=("governancebench/data/m29_scenarios.json",),
    ),
    Artifact(
        name="m30-red-team.json",
        module="evaluation.m30_red_team",
    ),
    Artifact(
        name="performance.json",
        module="evaluation.performance",
        args=("--iterations", "250"),
        determinism=ENVIRONMENT,
        required_keys=("iterations", "max_ms", "mean_ms", "min_ms", "platform", "python"),
    ),
)


class ReproductionError(Exception):
    """Raised when the manifest itself cannot be read or is malformed."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _strip(value: Any, parts: list[str]) -> Any:
    if not parts:
        return value
    head, rest = parts[0], parts[1:]
    if head == "*":
        if isinstance(value, list):
            return [_strip(item, rest) for item in value]
        if isinstance(value, dict):
            return {key: _strip(item, rest) for key, item in value.items()}
        return value
    if not isinstance(value, dict) or head not in value:
        return value
    if not rest:
        return {key: item for key, item in value.items() if key != head}
    return {**value, head: _strip(value[head], rest)}


def strip_volatile(payload: Any, volatile_fields: tuple[str, ...]) -> Any:
    """Remove dotted-path fields (``*`` matches any list item or key)."""
    for path in volatile_fields:
        payload = _strip(payload, path.split("."))
    return payload


def canonical_json(payload: Any) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def canonical_digest(payload: Any, volatile_fields: tuple[str, ...] = ()) -> str:
    return sha256_bytes(canonical_json(strip_volatile(payload, volatile_fields)))


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def input_digests(root: Path = REPO_ROOT) -> dict[str, dict[str, Any]]:
    digests = {}
    for relative in INPUT_FILES:
        data = (root / relative).read_bytes()
        digests[relative] = {"bytes": len(data), "sha256": sha256_bytes(data)}
    return digests


def artifact_entry(artifact: Artifact, payload: Any) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "command": " ".join(artifact.command()),
        "determinism": artifact.determinism,
        "path": artifact.path,
    }
    if artifact.inputs:
        entry["inputs"] = list(artifact.inputs)
    if artifact.determinism == DETERMINISTIC:
        entry["canonical_sha256"] = canonical_digest(payload, artifact.volatile_fields)
        entry["volatile_fields"] = list(artifact.volatile_fields)
    else:
        entry["required_keys"] = list(artifact.required_keys)
    return entry


def package_version(root: Path = REPO_ROOT) -> str:
    """Read the project version from pyproject.toml (no tomllib on 3.10)."""
    match = re.search(
        r'^version\s*=\s*"([^"]+)"', (root / "pyproject.toml").read_text(encoding="utf-8"), re.M
    )
    if match is None:
        raise ReproductionError("pyproject.toml has no project version")
    return match.group(1)


def build_manifest(reports: dict[str, Any], root: Path = REPO_ROOT) -> dict[str, Any]:
    return {
        "manifest_version": MANIFEST_VERSION,
        "package_version": package_version(root),
        "canonicalization": "JSON, sorted keys, compact separators, UTF-8, volatile fields removed",
        "inputs": input_digests(root),
        "artifacts": {
            artifact.name: artifact_entry(artifact, reports[artifact.name]) for artifact in ARTIFACTS
        },
    }


def load_manifest(root: Path = REPO_ROOT) -> dict[str, Any]:
    path = root / MANIFEST_PATH
    try:
        manifest = _load_json(path)
    except (OSError, json.JSONDecodeError) as exc:
        raise ReproductionError(f"cannot read {MANIFEST_PATH}: {exc}") from exc
    if not isinstance(manifest, dict) or manifest.get("manifest_version") != MANIFEST_VERSION:
        raise ReproductionError(f"unsupported manifest version in {MANIFEST_PATH}")
    for key in ("inputs", "artifacts"):
        if not isinstance(manifest.get(key), dict):
            raise ReproductionError(f"manifest is missing '{key}'")
    return manifest


def generate(artifact: Artifact, output_dir: Path, root: Path = REPO_ROOT) -> Path:
    """Run one report generator into ``output_dir`` and return the file path."""
    output = output_dir / artifact.name
    command = [sys.executable, *artifact.command(str(output))[1:], "--check"]
    completed = subprocess.run(
        command, cwd=root, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, check=False
    )
    if completed.returncode != 0:
        raise ReproductionError(
            f"{artifact.module} exited with {completed.returncode}: {completed.stderr.strip()[-500:]}"
        )
    return output


def _check_payload(
    artifact: Artifact, entry: dict[str, Any], payload: Any, label: str, failures: list[str]
) -> None:
    if artifact.determinism == DETERMINISTIC:
        digest = canonical_digest(payload, artifact.volatile_fields)
        if digest != entry.get("canonical_sha256"):
            failures.append(f"{artifact.name}: {label} digest {digest[:12]} does not match manifest")
    else:
        if not isinstance(payload, dict):
            failures.append(f"{artifact.name}: {label} is not a JSON object")
            return
        missing = sorted(set(entry.get("required_keys", [])) - set(payload))
        if missing:
            failures.append(f"{artifact.name}: {label} is missing keys {missing}")


def verify(
    root: Path = REPO_ROOT, regenerated_dir: Path | None = None
) -> dict[str, Any]:
    """Verify inputs and committed reports, and regenerated ones if given."""
    failures: list[str] = []
    manifest = load_manifest(root)

    actual_inputs = input_digests(root)
    if set(manifest["inputs"]) != set(actual_inputs):
        failures.append(
            "manifest inputs differ from the registered input files: "
            f"{sorted(set(manifest['inputs']) ^ set(actual_inputs))}"
        )
    for relative, digest in actual_inputs.items():
        expected = manifest["inputs"].get(relative, {})
        if expected.get("sha256") != digest["sha256"]:
            failures.append(f"input {relative} has changed since the manifest was written")

    registered = {artifact.name for artifact in ARTIFACTS}
    if set(manifest["artifacts"]) != registered:
        failures.append(
            "manifest artifacts differ from the registry: "
            f"{sorted(set(manifest['artifacts']) ^ registered)}"
        )
    on_disk = {
        path.name for path in (root / "reports").glob("*.json") if path.name != MANIFEST_PATH.name
    }
    if on_disk - registered:
        failures.append(f"reports without a manifest entry: {sorted(on_disk - registered)}")

    results = []
    for artifact in ARTIFACTS:
        entry = manifest["artifacts"].get(artifact.name)
        if entry is None:
            continue
        before = len(failures)
        try:
            committed = _load_json(root / artifact.path)
        except (OSError, json.JSONDecodeError) as exc:
            failures.append(f"{artifact.name}: cannot read committed report: {exc}")
        else:
            _check_payload(artifact, entry, committed, "committed report", failures)
        if regenerated_dir is not None:
            try:
                regenerated = _load_json(regenerated_dir / artifact.name)
            except (OSError, json.JSONDecodeError) as exc:
                failures.append(f"{artifact.name}: cannot read regenerated report: {exc}")
            else:
                _check_payload(artifact, entry, regenerated, "regenerated report", failures)
        results.append(
            {
                "artifact": artifact.name,
                "determinism": artifact.determinism,
                "status": "ok" if len(failures) == before else "mismatch",
            }
        )

    return {
        "manifest_version": manifest["manifest_version"],
        "regenerated": regenerated_dir is not None,
        "environment": {"platform": platform.platform(), "python": platform.python_version()},
        "inputs_checked": len(actual_inputs),
        "artifacts": results,
        "failures": failures,
        "passed": not failures,
    }


def regenerate_all(output_dir: Path, root: Path = REPO_ROOT) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    return {artifact.name: _load_json(generate(artifact, output_dir, root)) for artifact in ARTIFACTS}


def update(root: Path = REPO_ROOT) -> dict[str, Any]:
    """Regenerate every report in place and rewrite the manifest."""
    reports = regenerate_all(root / "reports", root)
    manifest = build_manifest(reports, root)
    (root / MANIFEST_PATH).write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="regenerate all reports and verify (default)")
    mode.add_argument("--verify-only", action="store_true", help="hash committed files without regenerating")
    mode.add_argument("--update", action="store_true", help="regenerate reports in place and rewrite the manifest")
    parser.add_argument("--output-dir", type=Path, help="keep regenerated reports here instead of a temp dir")
    args = parser.parse_args(argv)

    try:
        if args.update:
            manifest = update()
            print(json.dumps(manifest, indent=2, sort_keys=True))
            return 0
        if args.verify_only:
            summary = verify()
        elif args.output_dir is not None:
            regenerate_all(args.output_dir)
            summary = verify(regenerated_dir=args.output_dir)
        else:
            with tempfile.TemporaryDirectory(prefix="governance-reproduce-") as tmp:
                regenerate_all(Path(tmp))
                summary = verify(regenerated_dir=Path(tmp))
    except ReproductionError as exc:
        print(json.dumps({"passed": False, "failures": [str(exc)]}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
