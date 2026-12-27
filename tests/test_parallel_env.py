"""Ordered parallel SYSTEM exports and serial dataset fallback."""

import importlib
import json
import sys

import pytest

from reg2es.models import MultiprocessingUtils as multiprocessing
from reg2es.models import ParallelEnv
from reg2es.presenters.Reg2jsonPresenter import Reg2jsonPresenter
from reg2es.views.Reg2jsonView import entry_point
from tests.test_other_plugin_recovery import BAD, MAKE, sz, write_hive


def system_hive(directory, values=None):
    directory.mkdir()
    path = directory / "SYSTEM"
    path.write_bytes(MAKE() if values is None else MAKE(values=values))
    return path


@pytest.mark.parametrize(
    "args", [[], ["--plugin", "localgroups"], ["--plugin", "env", "--plugin", "gpo"]]
)
def test_workers_reject_unsupported_plugin_sets(monkeypatch, capsys, args):
    monkeypatch.setattr(sys, "argv", ["reg2json", "SYSTEM", "-j", "2", *args])
    with pytest.raises(SystemExit) as exc:
        entry_point()
    assert exc.value.code == 2
    assert "--plugin env alone" in capsys.readouterr().err


@pytest.mark.parametrize("flags", [
    ["-m"],
    ["--plugin", "env", "-M", "-m"],
    ["--plugin", "env", "-M", "-j2"],
    ["--plugin", "env", "--no-multiprocess", "-m"],
    ["--plugin", "env", "-j2", "--no-multiprocess"],
])
def test_reject_invalid_modes_before_reading_hives(monkeypatch, flags):
    monkeypatch.setattr(sys, "argv", ["reg2json", "SYSTEM", *flags])
    with pytest.raises(SystemExit) as exc:
        entry_point()
    assert exc.value.code == 2


def test_auto_workers_only_for_many_small_system_hives(monkeypatch, tmp_path):
    view = importlib.import_module("reg2es.views.Reg2jsonView")
    monkeypatch.setattr(multiprocessing, "available_cpus", lambda: 8)
    source = system_hive(tmp_path / "small")
    large = tmp_path / "large"
    large.mkdir()
    (large / "SYSTEM").write_bytes(bytes(1024 * 1024 + 1))
    inputs = [source] * 499
    monkeypatch.setattr(view, "collect_registry_hives", lambda _: (inputs, [], [], []))
    workers = []
    monkeypatch.setattr(
        Reg2jsonPresenter, "export_json", lambda self: workers.append(self.workers)
    )

    def run(*args):
        monkeypatch.setattr(sys, "argv", ["reg2json", str(source), *args])
        entry_point()

    run("--plugin", "env")
    inputs.append(source)
    run("--plugin", "env")
    run("--plugin", "env", "--workers", "1")
    run("--plugin", "env", "--no-multiprocess")
    run("-M")
    run()
    inputs[-1] = large / "SYSTEM"
    run("--plugin", "env")
    run("--plugin", "env", "-m")
    assert workers == [1, 4, 1, 1, 1, 1, 1, 4]


@pytest.mark.parametrize("output_format,split", [("json", False), ("jsonl", True)])
def test_parallel_env_matches_serial_bytes_and_diagnostics(
    tmp_path, output_format, split
):
    first = system_hive(tmp_path / "a", [sz("First", "一"), BAD, sz("Last", "三")])
    second = system_hive(tmp_path / "b")
    broken = system_hive(tmp_path / "c")
    broken.write_bytes(b"regf")
    inputs = [second, broken, first]
    originals = [path.read_bytes() for path in inputs]
    results = []
    for workers in (1, 2):
        target = tmp_path / f"out{workers}"
        presenter = Reg2jsonPresenter(
            inputs,
            str(target),
            is_quiet=True,
            chunk_size=2,
            plugin_names=["env"],
            additional_tags=["test"],
            split=split,
            output_format=output_format,
            workers=workers,
        )
        (path,) = presenter.export_json()
        assert presenter.successful_records == 11
        assert presenter.failed_records == 2
        assert presenter.errors[0]["hive_path"] == str(broken)
        assert presenter.errors[1]["value"] == "broken"
        results.append((path.read_bytes(), presenter.errors))
    assert results[0] == results[1]
    assert [path.read_bytes() for path in inputs] == originals
    assert not list(tmp_path.rglob(".*.tmp"))


def test_mixed_env_restarts_before_publishing(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(multiprocessing, "available_cpus", lambda: 2)
    first = system_hive(tmp_path / "a")
    (tmp_path / "b").mkdir()
    user = write_hive(
        tmp_path / "b", "NTUSER.DAT", [("Environment", [sz("User", "value")])]
    )
    last = system_hive(tmp_path / "c")
    target = tmp_path / "out.jsonl"
    target.write_bytes(b"old")
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "reg2json",
            "--plugin",
            "env",
            "-j",
            "2",
            "--size",
            "1",
            "--format",
            "jsonl",
            "-q",
            "-o",
            str(target),
            str(user),
            str(last),
            str(first),
        ],
    )
    entry_point()
    assert "Exporting serially" in capsys.readouterr().err
    paths = [
        json.loads(line)["log"]["file"]["path"]
        for line in target.read_bytes().splitlines()
    ]
    assert paths == [str(first)] * 9 + [str(last)] * 9 + [str(user)]
    assert not list(tmp_path.glob(".*.tmp"))


def test_worker_refuses_to_truncate_large_results(tmp_path, monkeypatch):
    path = system_hive(tmp_path / "a")
    monkeypatch.setattr(ParallelEnv, "_MAX_RECORDS", 3)
    with pytest.raises(ParallelEnv.SerialExportRequired):
        ParallelEnv._read_env_batch([path], tags=[])


def test_batches_limit_files_and_separate_large_hives(tmp_path, monkeypatch):
    paths = [system_hive(tmp_path / str(index)) for index in range(8)]
    paths[4].write_bytes(bytes(20000))
    monkeypatch.setattr(ParallelEnv, "_BATCH_BYTES", 16384)
    assert list(ParallelEnv._batches(paths, 2)) == [
        paths[:2],
        paths[2:4],
        paths[4:5],
        paths[5:7],
        paths[7:],
    ]
    monkeypatch.setattr(ParallelEnv, "_MAX_HIVES", 1)
    assert list(ParallelEnv._batches(paths, 2)) == [[path] for path in paths]


def test_workers_do_not_publish_over_late_log_alias(tmp_path, monkeypatch):
    presenter = importlib.import_module("reg2es.presenters.Reg2jsonPresenter")
    paths = [system_hive(tmp_path / name) for name in ("first", "second")]
    target = tmp_path / "env.jsonl"
    target.write_bytes(b"previous export")
    log = paths[-1].with_suffix(".LOG1")

    def link_after_batch(runner, workers):
        yield [{"ok": True}]
        log.hardlink_to(target)

    monkeypatch.setattr(presenter, "env_chunks", link_after_batch)
    export = Reg2jsonPresenter(
        paths,
        str(target),
        is_quiet=True,
        plugin_names=["env"],
        output_format="jsonl",
        workers=2,
    )
    with pytest.raises(ValueError, match="different files"):
        export.export_json()
    assert target.samefile(log)
    assert target.read_bytes() == b"previous export"
    assert not list(tmp_path.glob(".*.tmp"))
