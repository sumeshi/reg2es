"""Registry exports must never replace a primary hive's transaction logs."""

from pathlib import Path
import runpy
import sys

import pytest

from reg2es.models.Reg2es import Reg2es, _find_transaction_logs, collect_registry_hives
from reg2es.presenters.Reg2jsonPresenter import Reg2jsonPresenter
from reg2es.views.Reg2jsonView import entry_point


@pytest.fixture
def hive(tmp_path):
    artifact = Path(__file__).resolve().parents[1] / ".github" / "artifact_fixture.py"
    return runpy.run_path(str(artifact))["create_artifact"](tmp_path / "original")


@pytest.fixture
def link(tmp_path, hive):
    path = tmp_path / "links" / "backup"
    path.parent.mkdir()
    path.symlink_to(hive)
    return path


@pytest.mark.parametrize("suffix", ["LOG", "lOg1", "Log2"])
@pytest.mark.parametrize("source", ["hive", "link", "directory"])
def test_cli_protects_logs_of_resolved_hive(
    hive, link, source, suffix, monkeypatch, capsys
):
    source = {"hive": hive, "link": link, "directory": link.parent}[source]
    log = hive.with_name("System." + suffix)
    log.write_bytes(b"original log")
    inputs, errors, _, protected = collect_registry_hives([source])
    assert inputs == [hive.resolve()]
    assert not errors
    assert log.resolve() in protected

    monkeypatch.setattr(
        sys, "argv", ["reg2json", str(source), "--plugin", "env", "-q", "-o", str(log)]
    )
    with pytest.raises(SystemExit) as exc:
        entry_point()
    assert exc.value.code == 1
    assert "different files" in capsys.readouterr().err
    assert log.read_bytes() == b"original log"


@pytest.mark.parametrize("side", ["link", "hive"])
def test_direct_presenter_checks_both_sides_without_cli_snapshot(hive, link, side):
    primary = link if side == "link" else hive
    log = primary.with_suffix(".LOG1")
    log.write_bytes(b"original log")
    with pytest.raises(ValueError, match="different files"):
        Reg2jsonPresenter(link, str(log), plugin_names=["env"]).export_json()
    assert log.read_bytes() == b"original log"


@pytest.mark.parametrize("side", ["link", "hive"])
@pytest.mark.parametrize("split", [False, True])
def test_cli_rechecks_late_log_alias_before_publishing(
    tmp_path, hive, link, side, split, monkeypatch, capsys
):
    primary = link if side == "link" else hive
    log = primary.with_suffix(".LoG2")
    output = tmp_path / "env.jsonl"
    output.write_bytes(b"previous export")
    generate = Reg2es.gen_records

    def generate_then_link(self):
        yield from generate(self)
        log.hardlink_to(output)

    monkeypatch.setattr(Reg2es, "gen_records", generate_then_link)
    args = ["reg2json", str(link.parent), "--plugin", "env", "-q", "--format", "jsonl"]
    args += ["--split", "-o", str(tmp_path)] if split else ["-o", str(output)]
    monkeypatch.setattr(sys, "argv", args)
    with pytest.raises(SystemExit) as exc:
        entry_point()
    assert exc.value.code == 1
    assert "different files" in capsys.readouterr().err
    assert output.samefile(log)
    assert log.read_bytes() == b"previous export"
    assert not list(tmp_path.glob(".*.tmp"))


def test_legacy_log_is_protected_without_changing_recovery_selection(hive):
    legacy = hive.with_suffix(".LOG")
    recovery = hive.with_suffix(".LoG1")
    unrelated = hive.with_name("OTHER.LOG1")
    for path in (legacy, recovery, unrelated):
        path.write_bytes(b"test log")
    assert _find_transaction_logs(hive) == [recovery]
    _, _, _, protected = collect_registry_hives([hive])
    assert set(protected) == {hive.resolve(), legacy.resolve(), recovery.resolve()}
