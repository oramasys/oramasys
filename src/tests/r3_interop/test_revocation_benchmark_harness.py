"""Unit regressions for benchmark workload construction, not C6 measurements."""
from pathlib import Path
import importlib
from types import ModuleType
from types import SimpleNamespace

import pytest


@pytest.fixture
def benchmark(monkeypatch: pytest.MonkeyPatch) -> ModuleType:
    """Import the standalone script and its sibling adapter without global path changes."""
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[3] / "scripts"))
    module = importlib.import_module("benchmark_revocation_availability")
    # Unit-level workload tests are not physical runtime qualifications.
    monkeypatch.setattr(module, "require_c6_runtime", lambda: {"sqlite_version": "unit-test-stub"})
    return module


def test_refresh_snapshot_stays_within_configured_feed_size(tmp_path: Path, benchmark: ModuleType) -> None:
    """Refreshing a 2-event cell never grows beyond its declared workload."""
    feed = benchmark.Feed(tmp_path, 2)
    assert len(feed.snapshot()[1]) == 2
    assert len(feed.snapshot()[1]) == 2


def test_snapshot_failure_is_counted(benchmark: ModuleType) -> None:
    """A snapshot construction failure is reported as a failed refresh."""
    class BrokenFeed:
        """Feed whose snapshot construction fails."""

        def snapshot(self) -> object:
            """Simulate a producer failure."""
            raise OSError("snapshot failed")

    failures: dict[str, int] = {}
    benchmark.refresh_once(BrokenFeed(), object(), [], failures)
    assert failures == {"OSError": 1}


def test_refresh_thread_timeout_is_not_success(benchmark: ModuleType) -> None:
    """A still-running refresher cannot be reported as a completed cell."""
    class StuckThread:
        """Represent a refresher that does not stop."""

        def join(self, timeout: float) -> None:
            """Return without stopping."""

        def is_alive(self) -> bool:
            """Report that the refresher remains active."""
            return True

    with pytest.raises(RuntimeError, match="refresher did not stop"):
        benchmark.join_refresher(StuckThread())


def test_fd_preflight_refuses_before_store_setup(benchmark: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """An insufficient soft limit refuses before creating any producer or store."""
    fake = SimpleNamespace(RLIMIT_NOFILE=7, RLIM_INFINITY=-1, getrlimit=lambda _: (1024, 1024))
    monkeypatch.setattr(benchmark, "resource", fake, raising=False)

    def unexpected(*args: object, **kwargs: object) -> None:
        """Fail if setup starts before the capacity check."""
        pytest.fail("setup started before descriptor preflight")

    monkeypatch.setattr(benchmark, "Feed", unexpected)
    with pytest.raises(RuntimeError, match=r"required.*available"):
        benchmark.measure(events=256, senders=8, sends=300, send_interval=0,
                          refresh_interval=15, refresher="separate", retries=0, work_dir=Path("unused"))


@pytest.mark.parametrize("limit", [100000, -1])
def test_fd_preflight_accepts_sufficient_or_infinite_limit(
    benchmark: ModuleType, monkeypatch: pytest.MonkeyPatch, limit: int,
) -> None:
    """A sufficient or unlimited soft limit passes without changing it."""
    fake = SimpleNamespace(RLIMIT_NOFILE=7, RLIM_INFINITY=-1, getrlimit=lambda _: (limit, limit))
    monkeypatch.setattr(benchmark, "resource", fake, raising=False)
    assert benchmark.fd_preflight(8, 300)["status"] == "checked"


def test_fd_preflight_reports_unsupported(benchmark: ModuleType, monkeypatch: pytest.MonkeyPatch) -> None:
    """Platforms without resource explicitly report that capacity was not checked."""
    monkeypatch.setattr(benchmark, "resource", None, raising=False)
    assert benchmark.fd_preflight(8, 300)["status"] == "not_checked"


def test_schedule_does_not_drift_after_slow_send(benchmark: ModuleType) -> None:
    """Absolute schedules do not add prior service time to the next arrival."""
    assert benchmark.scheduled_at(10.0, 2, 0.2) == 10.4


def test_runtime_refusal_precedes_database_setup(
    benchmark: ModuleType, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A failed real-runtime preflight cannot start workload database construction."""
    def refuse() -> dict[str, object]:
        """Represent an unsupported embedded library, not a slow workload."""
        raise RuntimeError("SQLite runtime refused")

    def unexpected(*args: object, **kwargs: object) -> None:
        """Catch accidental DB setup before the gate."""
        pytest.fail("Feed constructed before runtime gate")

    monkeypatch.setattr(benchmark, "require_c6_runtime", refuse)
    monkeypatch.setattr(benchmark, "Feed", unexpected)
    with pytest.raises(RuntimeError, match="SQLite runtime refused"):
        benchmark.measure(events=0, senders=1, sends=1, send_interval=0,
                          refresh_interval=0, refresher="separate", retries=0, work_dir=Path("unused"))


def test_zero_error_confidence_bound(benchmark: ModuleType) -> None:
    """A 2400-sample success cannot establish a 0.1-percent population bound."""
    assert benchmark.final_error_upper_bound(0, 2400) > 0.001
    assert benchmark.final_error_upper_bound(0, 2400) < 0.0013
    assert benchmark.final_error_upper_bound(10, 10) == 1.0
    assert benchmark.final_error_upper_bound(1, 10) == pytest.approx(0.3941633)


def test_confidence_bound_rejects_invalid_counts(benchmark: ModuleType) -> None:
    """A malformed denominator must not produce a qualification statistic."""
    with pytest.raises(ValueError):
        benchmark.final_error_upper_bound(2, 1)


def test_diagnostics_do_not_include_exception_messages(benchmark: ModuleType) -> None:
    """Synthetic secret text is not included in exception diagnostics."""
    error = OSError("synthetic-private-value")
    assert benchmark.safe_error(error) == {"class": "OSError"}


def test_percentiles_use_nearest_rank(benchmark: ModuleType) -> None:
    """Small samples must use the documented nearest-rank definition."""
    assert benchmark.percentile([1.0, 2.0], 0.5) == 1.0


def test_every_send_is_recorded_without_overwriting_evidence(benchmark: ModuleType, tmp_path: Path) -> None:
    """A tiny real inert cell produces byte-readable, unique per-send records."""
    import json

    path = tmp_path / "samples.jsonl"
    result = benchmark.measure(events=1, senders=1, sends=2, send_interval=0,
                               refresh_interval=0, refresher="separate", retries=2,
                               work_dir=tmp_path, sample_path=path)
    samples = [json.loads(line) for line in path.read_text().splitlines()]
    assert len(samples) == result["scheduled_sends"] == result["sends"] == 2
    assert {(sample["sender"], sample["sequence"]) for sample in samples} == {(0, 0), (0, 1)}
    assert all(sample["finished_s"] >= sample["started_s"] >= sample["scheduled_s"] for sample in samples)
    assert result["final_error_count"] == 0
    assert result["runtime"]["sqlite_version"]
    assert result["cold_cache_lock_spans"]


def test_terminal_failures_stay_in_measured_population(
    benchmark: ModuleType, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Terminal refusals are neither retried nor mislabeled as first-try unavailability."""
    from orama.graph.final_boundary import FinalBoundaryRefused

    calls: list[int] = []

    def refuse(*args: object, **kwargs: object) -> None:
        """Refuse an inert send as a terminal policy decision."""
        calls.append(1)
        raise FinalBoundaryRefused("effects_disabled", terminal=True)

    monkeypatch.setattr(benchmark.SealedInertDriver, "send", refuse)
    result = benchmark.measure(events=0, senders=1, sends=2, send_interval=0,
                               refresh_interval=0, refresher="separate", retries=2, work_dir=tmp_path)
    assert len(calls) == 2
    assert result["final_error_count"] == 2
    assert result["first_try_unavailable_count"] == 0
    assert result["send_latency"]["p95_ms"] is None
    assert result["scheduled_latency"]["p95_ms"] is not None


def test_failed_refresh_has_schedule_and_failure_evidence(benchmark: ModuleType) -> None:
    """Snapshot failures cannot vanish from the refresh stage population."""
    class BrokenFeed:
        """Refuse snapshot construction before the adapter starts."""

        def snapshot(self) -> object:
            """Inject a synthetic failure without exposing its message."""
            raise OSError("synthetic-private-message")

    stages: list[dict[str, object]] = []
    benchmark.refresh_once(BrokenFeed(), object(), [], {}, stages, scheduled=0.0, sequence=7)
    assert len(stages) == 1
    assert stages[0]["sequence"] == 7
    assert stages[0]["scheduled_monotonic_s"] == 0.0
    assert stages[0]["queue_s"] >= 0
    assert stages[0]["outcome"] == "failed"
    assert "synthetic-private-message" not in str(stages)


def test_invocation_record_hashes_canonical_argv(benchmark: ModuleType) -> None:
    """The receipt's argv digest is reproducible from the recorded array alone."""
    import hashlib
    import json

    argv = ["py.exe", "-I", "scripts/benchmark_revocation_availability.py", "--label", "café cell"]
    record = benchmark.invocation_record(argv)
    assert record["orig_argv"] == argv
    expected = hashlib.sha256(
        json.dumps(argv, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()
    assert record["argv_sha256"] == expected
    assert benchmark.invocation_record(argv + ["--retries", "2"])["argv_sha256"] != expected


def test_receipt_carries_invocation_without_changing_results(
    benchmark: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """main() records the launch argv at top level and leaves cells untouched."""
    import json

    launched = ["py.exe", "-I", "bench.py", "--senders", "1", "--sends", "1"]
    monkeypatch.setattr(benchmark.sys, "argv", launched[2:])
    monkeypatch.setattr(benchmark.sys, "orig_argv", launched)
    monkeypatch.setattr(benchmark, "measure", lambda **kwargs: {"stub": True})
    benchmark.main()
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["invocation"]["orig_argv"] == launched
    assert receipt["results"] == [{"stub": True}] * len(receipt["results"])
    assert len(receipt["invocation"]["argv_sha256"]) == 64


def _run_main(
    benchmark: ModuleType, monkeypatch: pytest.MonkeyPatch, *extra: str
) -> list[dict[str, object]]:
    """Run main() for one stubbed cell and return the arguments each cell received."""
    cells: list[dict[str, object]] = []
    argv = ["bench.py", "--senders", "1", "--sends", "1", *extra]
    monkeypatch.setattr(benchmark.sys, "argv", argv)
    monkeypatch.setattr(benchmark, "measure", lambda **kwargs: cells.append(kwargs) or {"stub": True})
    benchmark.main()
    return cells


def test_databases_are_created_in_the_named_work_dir(
    tmp_path: Path, benchmark: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """measure() puts its stores under work_dir, whatever Python's default is."""
    work, other, seen = tmp_path / "work", tmp_path / "other", []
    work.mkdir()
    other.mkdir()
    monkeypatch.setattr(benchmark.tempfile, "tempdir", str(other))

    def feed(root: Path, events: int) -> None:
        """Record where the first database would go, then stop the cell."""
        seen.append(root)
        raise RuntimeError("stop here")

    monkeypatch.setattr(benchmark, "Feed", feed)
    with pytest.raises(RuntimeError, match="stop here"):
        benchmark.measure(events=0, senders=1, sends=1, send_interval=0, refresh_interval=0,
                          refresher="same", retries=0, work_dir=work)
    assert [root.parent for root in seen] == [work]
    assert list(other.iterdir()) == [] and list(work.iterdir()) == []


def test_every_database_of_a_real_cell_is_under_the_work_dir(
    tmp_path: Path, benchmark: ModuleType, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every SQLite file a real cell opens, per-send stores included, is in work_dir."""
    import sqlite3
    from urllib.parse import unquote

    work, other, opened = tmp_path / "work", tmp_path / "other", []
    work.mkdir()
    other.mkdir()
    monkeypatch.setattr(benchmark.tempfile, "tempdir", str(other))
    real_connect = sqlite3.connect

    def connect(database: object, *args: object, **kwargs: object) -> sqlite3.Connection:
        """Record the database that is opened, then open it."""
        opened.append(unquote(str(database)).replace("\\", "/"))
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr(sqlite3, "connect", connect)
    result = benchmark.measure(events=1, senders=1, sends=2, send_interval=0, refresh_interval=0,
                               refresher="separate", retries=2, work_dir=work)
    assert result["outcomes"] == {"sent": 2}
    for name in ("adapter-attempts.db", "cache.db", "/attempt-0/", "/attempt-1/"):
        assert any(name in path for path in opened), name
    assert [path for path in opened if f"{work.as_posix()}/" not in path] == []
    assert list(other.iterdir()) == []


def test_work_dir_lost_between_cells_stops_without_fallback(
    tmp_path: Path, benchmark: ModuleType, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A later cell fails when the directory is gone; it does not move elsewhere."""
    work, other, cells = tmp_path / "work", tmp_path / "other", []
    work.mkdir()
    other.mkdir()
    monkeypatch.setattr(benchmark.tempfile, "tempdir", str(other))
    real_measure = benchmark.measure

    def measure(**kwargs: object) -> object:
        """Run the cell for real, then remove the directory after the first one."""
        cells.append(kwargs["events"])
        result = real_measure(**kwargs)
        work.rmdir()
        return result

    monkeypatch.setattr(benchmark, "measure", measure)
    monkeypatch.setattr(benchmark.sys, "argv", [
        "bench.py", "--events", "0", "1", "--senders", "1", "--sends", "1", "--send-interval", "0",
        "--refresh-interval", "0", "--work-dir", str(work)])
    with pytest.raises(FileNotFoundError):
        benchmark.main()
    assert cells == [0, 1]
    assert capsys.readouterr().out == ""
    assert list(other.iterdir()) == []


@pytest.mark.parametrize("value", ["", "."])
def test_work_dir_must_be_absolute(
    benchmark: ModuleType, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], value: str
) -> None:
    """An unset shell variable must not silently mean the current directory."""
    monkeypatch.setattr(benchmark, "measure", lambda **kwargs: pytest.fail("a cell ran"))
    monkeypatch.setattr(benchmark.sys, "argv", ["bench.py", "--work-dir", value])
    with pytest.raises(SystemExit) as stopped:
        benchmark.main()
    assert stopped.value.code == 2
    assert "--work-dir must be an absolute path" in capsys.readouterr().err


def test_receipt_records_the_named_work_dir(
    tmp_path: Path, benchmark: ModuleType, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """The receipt names the same directory every cell was given."""
    import json

    work = tmp_path / "work"
    work.mkdir()
    cells = _run_main(benchmark, monkeypatch, "--work-dir", str(work))
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["work_dir"] == {"requested": True, "path": str(work.resolve())}
    assert cells and all(cell["work_dir"] == work.resolve() for cell in cells)
    assert "tempdir" not in receipt
    assert list(work.iterdir()) == [], "the write check must clean up"


def test_receipt_shows_when_no_work_dir_was_requested(
    tmp_path: Path, benchmark: ModuleType, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Without the option Python's default is used, recorded and marked as not requested."""
    import json

    monkeypatch.setattr(benchmark.tempfile, "tempdir", str(tmp_path))
    cells = _run_main(benchmark, monkeypatch)
    receipt = json.loads(capsys.readouterr().out)
    assert receipt["work_dir"] == {"requested": False, "path": str(tmp_path.resolve())}
    assert cells and all(cell["work_dir"] == tmp_path.resolve() for cell in cells)


@pytest.mark.parametrize("case", ["missing", "file", "unwritable"])
def test_unusable_work_dir_stops_before_any_cell(
    tmp_path: Path, benchmark: ModuleType, monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str], case: str,
) -> None:
    """A work directory that cannot be used is refused; nothing falls back or runs."""
    work = tmp_path / "work"
    if case == "file":
        work.touch()
    elif case == "unwritable":
        work.mkdir()
        real_mkdir = benchmark.os.mkdir

        def mkdir(path: object, *args: object, **kwargs: object) -> None:
            """Refuse only new directories inside the work directory."""
            if Path(str(path)).parent == work.resolve():
                raise PermissionError(13, "denied")
            real_mkdir(path, *args, **kwargs)

        monkeypatch.setattr(benchmark.os, "mkdir", mkdir)
    monkeypatch.setattr(benchmark, "measure", lambda **kwargs: pytest.fail("a cell ran"))
    monkeypatch.setattr(benchmark.sys, "argv", ["bench.py", "--work-dir", str(work)])
    with pytest.raises(SystemExit) as stopped:
        benchmark.main()
    assert stopped.value.code == 2
    captured = capsys.readouterr()
    assert "--work-dir" in captured.err.splitlines()[-1] and captured.out == ""
