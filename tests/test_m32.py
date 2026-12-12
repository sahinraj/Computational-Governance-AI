"""Acceptance tests for the M32 reproducibility package."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from evaluation import reproduce
from evaluation.reproduce import (
    ARTIFACTS,
    INPUT_FILES,
    MANIFEST_PATH,
    ReproductionError,
    canonical_digest,
    strip_volatile,
    verify,
)

ROOT = reproduce.REPO_ROOT


def _copy_tree(tmp_path: Path) -> Path:
    """Copy the manifest, reports, inputs, and pyproject into an isolated root."""
    root = tmp_path / "repo"
    for relative in (*INPUT_FILES, "pyproject.toml", str(MANIFEST_PATH)):
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / relative, target)
    for artifact in ARTIFACTS:
        shutil.copy2(ROOT / artifact.path, root / artifact.path)
    return root


def test_committed_reports_and_inputs_match_the_manifest():
    summary = verify()
    assert summary["failures"] == []
    assert summary["passed"] is True
    assert summary["inputs_checked"] == len(INPUT_FILES)
    assert {row["artifact"] for row in summary["artifacts"]} == {a.name for a in ARTIFACTS}


def test_every_report_on_disk_is_registered_in_the_manifest():
    manifest = json.loads((ROOT / MANIFEST_PATH).read_text(encoding="utf-8"))
    on_disk = {p.name for p in (ROOT / "reports").glob("*.json") if p.name != MANIFEST_PATH.name}
    assert on_disk == set(manifest["artifacts"]) == {a.name for a in ARTIFACTS}


def test_manifest_is_deterministic_and_has_no_environment_fields():
    manifest_text = (ROOT / MANIFEST_PATH).read_text(encoding="utf-8")
    manifest = json.loads(manifest_text)
    reports = {a.name: json.loads((ROOT / a.path).read_text(encoding="utf-8")) for a in ARTIFACTS}
    rebuilt = reproduce.build_manifest(reports)
    assert rebuilt == manifest
    assert set(manifest) == {
        "artifacts",
        "canonicalization",
        "inputs",
        "manifest_version",
        "package_version",
    }
    assert manifest_text == json.dumps(rebuilt, indent=2, sort_keys=True) + "\n"


def test_canonical_digest_ignores_key_order_and_whitespace():
    assert canonical_digest({"b": 1, "a": [1, 2]}) == canonical_digest(
        json.loads('{ "a" : [1,2],\n "b": 1 }')
    )
    assert canonical_digest({"a": 1}) != canonical_digest({"a": 2})


def test_volatile_fields_are_removed_through_lists_only_at_the_declared_path():
    payload = {
        "systems": [{"mean_overhead_ms": 0.1, "accuracy": 1.0}, {"mean_overhead_ms": 9.0}],
        "mean_overhead_ms": 5,
    }
    stripped = strip_volatile(payload, ("systems.*.mean_overhead_ms",))
    assert stripped == {"systems": [{"accuracy": 1.0}, {}], "mean_overhead_ms": 5}
    assert payload["systems"][0]["mean_overhead_ms"] == 0.1


def test_timing_noise_does_not_change_the_governancebench_digest():
    artifact = next(a for a in ARTIFACTS if a.name == "governancebench.json")
    report = json.loads((ROOT / artifact.path).read_text(encoding="utf-8"))
    noisy = json.loads(json.dumps(report))
    for system in noisy["systems"]:
        system["mean_overhead_ms"] = 123.456
    assert canonical_digest(report, artifact.volatile_fields) == canonical_digest(
        noisy, artifact.volatile_fields
    )
    noisy["systems"][0]["accuracy"] = 0.5
    assert canonical_digest(report, artifact.volatile_fields) != canonical_digest(
        noisy, artifact.volatile_fields
    )


def test_tampered_report_is_detected(tmp_path):
    root = _copy_tree(tmp_path)
    path = root / "reports/m29-benchmark.json"
    report = json.loads(path.read_text(encoding="utf-8"))
    report["tampered"] = True
    path.write_text(json.dumps(report), encoding="utf-8")
    summary = verify(root)
    assert summary["passed"] is False
    assert any("m29-benchmark.json" in failure for failure in summary["failures"])


def test_changed_dataset_is_detected(tmp_path):
    root = _copy_tree(tmp_path)
    path = root / "governancebench/data/scenarios.json"
    path.write_bytes(path.read_bytes() + b"\n")
    summary = verify(root)
    assert summary["passed"] is False
    assert any("scenarios.json" in failure for failure in summary["failures"])


def test_unregistered_report_is_detected(tmp_path):
    root = _copy_tree(tmp_path)
    (root / "reports/new-evidence.json").write_text("{}", encoding="utf-8")
    summary = verify(root)
    assert any("new-evidence.json" in failure for failure in summary["failures"])


def test_environment_report_needs_structure_not_values(tmp_path):
    root = _copy_tree(tmp_path)
    path = root / "reports/performance.json"
    report = json.loads(path.read_text(encoding="utf-8"))
    report["mean_ms"] = 42.0
    path.write_text(json.dumps(report), encoding="utf-8")
    assert verify(root)["passed"] is True
    del report["mean_ms"]
    path.write_text(json.dumps(report), encoding="utf-8")
    summary = verify(root)
    assert summary["passed"] is False
    assert any("mean_ms" in failure for failure in summary["failures"])


def test_missing_or_wrong_version_manifest_fails_closed(tmp_path):
    root = _copy_tree(tmp_path)
    (root / MANIFEST_PATH).unlink()
    with pytest.raises(ReproductionError):
        verify(root)
    (root / MANIFEST_PATH).write_text('{"manifest_version": "0.1"}', encoding="utf-8")
    with pytest.raises(ReproductionError):
        verify(root)


def test_full_regeneration_reproduces_every_report(tmp_path):
    assert reproduce.main(["--output-dir", str(tmp_path)]) == 0
    summary = verify(regenerated_dir=tmp_path)
    assert summary["passed"] is True
    assert summary["regenerated"] is True
