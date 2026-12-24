"""Exercise the POSIX limits and the ratified native Windows C6 p95 ceilings."""
from __future__ import annotations

import importlib
import json
from pathlib import Path
from types import ModuleType

import pytest


@pytest.fixture
def budget(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """Import the scripts-level budget module the way the harness tests do."""
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[2] / "scripts"))
    return importlib.import_module("c6_latency_budget")


def _result(scheduled_p95: float | None, send_p95: float | None = 40.0,
            scheduled_p99: float | None = 160.0) -> dict:
    """Shape of benchmark_revocation_availability output that the budget reads."""
    return {
        "scheduled_latency": {"p95_ms": scheduled_p95, "p99_ms": scheduled_p99},
        "send_latency": {"p95_ms": send_p95},
    }


@pytest.mark.parametrize("p95", [150.0, 175.0, 200.0])
def test_windows_p95_meets_ceiling(budget: ModuleType, p95: float) -> None:
    """The target, values above it, and the inclusive ceiling pass both metrics."""
    assert budget.violations(_result(p95, send_p95=p95), "windows-native") == []


@pytest.mark.parametrize(("scheduled", "send", "expected"), [
    (200.1, 150.0, "scheduled_p95_ms 200.1 > 200"),
    (150.0, 200.1, "send_p95_ms 200.1 > 200"),
])
def test_windows_p95_ceilings_are_independent(
    budget: ModuleType, scheduled: float, send: float, expected: str,
) -> None:
    """Either metric can exceed the binding limit independently."""
    assert budget.violations(_result(scheduled, send_p95=send), "windows-native") == [expected]


def test_posix_scheduled_p95_keeps_60(budget: ModuleType) -> None:
    assert budget.violations(_result(60.0), "posix") == []
    assert budget.violations(_result(61.0), "posix") == ["scheduled_p95_ms 61.0 > 60"]


def test_posix_does_not_inherit_the_windows_budget(budget: ModuleType) -> None:
    assert budget.violations(_result(139.2), "posix")


def test_posix_send_p95_stays_60(budget: ModuleType) -> None:
    """Keep the separate successful-send ceiling for Mac and POSIX."""
    assert budget.violations(_result(60.0, send_p95=61.0), "posix") == [
        "send_p95_ms 61.0 > 60"]


@pytest.mark.parametrize("key", ["posix", "windows-native"])
def test_scheduled_p99_stays_250_everywhere(budget: ModuleType, key: str) -> None:
    assert budget.violations(_result(50.0, scheduled_p99=251.0), key) == [
        "scheduled_p99_ms 251.0 > 250"]


@pytest.mark.parametrize("missing", ["scheduled", "send", "p99"])
def test_missing_measurement_fails_closed(budget: ModuleType, missing: str) -> None:
    values = {"scheduled": (None, 40.0, 160.0), "send": (50.0, None, 160.0),
              "p99": (50.0, 40.0, None)}[missing]
    assert budget.violations(_result(*values), "posix")


def test_unknown_platform_key_is_refused(budget: ModuleType) -> None:
    with pytest.raises(ValueError):
        budget.violations(_result(10.0), "darwin")


def test_platform_key_maps_only_nt_to_windows(budget: ModuleType) -> None:
    assert budget.platform_key("nt") == "windows-native"
    assert budget.platform_key("posix") == "posix"


def test_windows_budget_reports_ratified_targets(budget: ModuleType) -> None:
    """Distinguish the reported targets from the binding ceilings."""
    entry = budget.BUDGETS["windows-native"]
    assert entry["status"] == "ratified"
    assert entry["scheduled_p95_target_ms"] == entry["send_p95_target_ms"] == 150
    assert entry["scheduled_p95_ms"] == entry["send_p95_ms"] == 200
    assert budget.BUDGETS["posix"]["status"] == "ratified"


def test_pr100_evidence_runs_fit_the_windows_budget(budget: ModuleType) -> None:
    """The four PR 100 runs (scheduled p95 / p99) sit inside the new Windows budget."""
    for p95, p99 in ((139.2, 162.8), (138.4, 164.7), (139.1, 168.5), (136.3, 166.7)):
        assert budget.violations(_result(p95, scheduled_p99=p99), "windows-native") == []


def test_cli_exit_code_and_no_qualification_claim(budget: ModuleType, tmp_path: Path,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "run.json"
    path.write_text(json.dumps(_result(61.0)))
    assert budget.main([str(path), "--platform", "posix"]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["within_budget"] is False
    assert report["qualifies_run"] is False


def _receipt(*cells: dict) -> dict:
    """Shape benchmark_revocation_availability prints: metadata plus a results list."""
    return {"label": "t", "python": "3.13.18", "platform": "Darwin", "results": list(cells)}


def test_receipt_with_results_list_is_checked_per_cell(budget: ModuleType) -> None:
    report = budget.check_receipt(_receipt(_result(55.0), _result(58.0)), "posix")
    assert report["within_budget"] is True
    assert report["cells"] == 2
    assert report["violations"] == []


def test_receipt_reports_the_failing_cell_index(budget: ModuleType) -> None:
    report = budget.check_receipt(_receipt(_result(55.0), _result(61.0)), "posix")
    assert report["within_budget"] is False
    assert report["violations"] == ["cell 1: scheduled_p95_ms 61.0 > 60"]


@pytest.mark.parametrize("receipt", [
    {"results": []},
    {"results": "nope"},
    {"label": "no results key"},
    {"results": [None]},
])
def test_receipt_with_no_usable_cells_fails_closed(budget: ModuleType, receipt: dict) -> None:
    assert budget.check_receipt(receipt, "posix")["within_budget"] is False


def test_bare_single_result_dict_is_still_accepted(budget: ModuleType) -> None:
    assert budget.check_receipt(_result(55.0), "posix")["within_budget"] is True


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf"), "NaN", "inf",
                                 "fast", True, [], {}])
def test_non_finite_or_non_numeric_measurement_is_rejected(budget: ModuleType, bad: object) -> None:
    found = budget.violations(_result(bad), "posix")  # type: ignore[arg-type]
    assert found == ["scheduled_p95_ms not a finite number"]


def test_nan_scheduled_p95_cannot_pass_with_other_measures_in_budget(budget: ModuleType) -> None:
    assert budget.violations(_result(float("nan"), send_p95=10.0, scheduled_p99=10.0),
                             "windows-native") != []


def test_cli_accepts_the_real_receipt_shape(budget: ModuleType, tmp_path: Path,
                                            capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(_receipt(_result(55.0))))
    assert budget.main([str(path), "--platform", "posix"]) == 0
    assert json.loads(capsys.readouterr().out)["qualifies_run"] is False


def test_cli_rejects_nan_json_constants(budget: ModuleType, tmp_path: Path) -> None:
    """Python's json accepts a bare NaN token; the checker must still fail closed."""
    path = tmp_path / "nan.json"
    path.write_text('{"scheduled_latency": {"p95_ms": NaN, "p99_ms": 1.0}, '
                    '"send_latency": {"p95_ms": 1.0}}')
    assert budget.main([str(path), "--platform", "posix"]) == 1


def test_receipt_matches_the_structure_the_harness_emits(budget: ModuleType) -> None:
    """Mirror scripts/benchmark_revocation_availability.py: extra per-cell fields are ignored."""
    cell = {
        "runtime": {"python": "3.13.18"}, "file_descriptors": {}, "events": 256, "senders": 8,
        "sends": 2400, "elapsed_s": 480.1, "outcomes": {"sent": 2400},
        "send_latency": {"p50_ms": 4.0, "p95_ms": 9.5, "p99_ms": 20.0, "max_ms": 51.0},
        "scheduled_latency": {"p50_ms": 73.8, "p95_ms": 139.2, "p99_ms": 162.8, "max_ms": 300.0},
        "queue_latency": {"p95_ms": 120.0}, "first_try_unavailable_count": 0,
    }
    receipt = {"label": "pr100-control-a", "python": "3.13.14", "platform": "Windows",
               "work_dir": {"requested": False, "path": "synthetic"}, "results": [cell]}
    assert budget.check_receipt(receipt, "windows-native")["within_budget"] is True
    assert budget.check_receipt(receipt, "posix")["violations"] == [
        "cell 0: scheduled_p95_ms 139.2 > 60"]
