"""Core tests for plugin discovery, conversion, and dataset execution."""

from __future__ import annotations

import base64
import logging
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import msgspec
from Registry import Registry
from Registry.Registry import RegBin, RegDWord, RegSZ

from reg2es.models.Reg2es import (
    Reg2es,
    RegistryRecoveryError,
    _build_hive_dataset,
    _close_parsers,
    _normalize_value,
    _resolve_source,
    _timestamp_to_iso,
    _prepare_registry_hive,
    detect_hive_type,
    collect_registry_hives,
    discover_plugins,
    is_transaction_log,
    plugin_matches_hive,
    plugin_result_to_document,
    resolve_plugin_names,
)
from reg2es.plugins import BasePlugin, PluginResult
from tests.regrippy.reg_mock import RegistryKeyMock, RegistryMock, RegistryValueMock


def _runner(plugin_name, plugin, *, chunk_size=100, error_policy="raise"):
    runner = Reg2es.__new__(Reg2es)
    runner.input_paths = [Path("/host/SYSTEM")]
    runner.chunk_size = chunk_size
    runner.error_policy = error_policy
    runner.plugins = [(plugin_name, plugin)]
    return runner


def _fake_registry(**attrs):
    values = {
        "_reg2es_recovery": None,
        "_reg2es_temporary_path": None,
        **attrs,
    }
    return SimpleNamespace(**values)


def test_plugin_discovery_and_selection() -> None:
    discovered = discover_plugins()
    names = [name for name, _plugin in discovered]
    assert names == sorted(names)

    selected = resolve_plugin_names(["services", "run"], discovered)
    assert [name for name, _plugin in selected] == ["services", "run"]

    defaults = resolve_plugin_names(None, discovered)
    assert "regtime" not in [name for name, _plugin in defaults]
    assert [
        name for name, _plugin in resolve_plugin_names(["regtime"], discovered)
    ] == ["regtime"]

    with pytest.raises(ValueError, match="Unknown plugin"):
        resolve_plugin_names(["missing"], discovered)


def test_hive_detection_prefers_parser_and_uses_safe_fallback() -> None:
    registry = MagicMock()
    registry.hive_type.return_value.value = "software"
    assert detect_hive_type(registry, Path("renamed.bin")) == "SOFTWARE"

    registry.hive_type.side_effect = ValueError("unknown")
    assert detect_hive_type(registry, Path("SYSTEM.LOG1")) == "UNKNOWN"
    assert detect_hive_type(registry, Path("sample.bin")) == "UNKNOWN"


@pytest.mark.parametrize(
    "name",
    ["SYSTEM.LOG", "SYSTEM.LOG1", "SYSTEM.log2", "user.dat.LoG1"],
)
def test_transaction_logs_are_recognized_case_insensitively(name) -> None:
    assert is_transaction_log(Path(name))


def test_clean_hive_ignores_stale_logs(tmp_path, monkeypatch) -> None:
    hive = tmp_path / "SYSTEM"
    hive.write_bytes(b"clean evidence")
    (tmp_path / "SYSTEM.LOG1").write_bytes(b"invalid stale log")
    monkeypatch.setattr(
        "reg2es.models.Reg2es._primary_recovery_required", lambda _path: False
    )

    parser_path, recovery = _prepare_registry_hive(hive)

    assert parser_path == hive
    assert recovery is None
    assert hive.read_bytes() == b"clean evidence"


def test_dirty_hive_without_logs_fails_explicitly(tmp_path, monkeypatch) -> None:
    hive = tmp_path / "SYSTEM"
    hive.write_bytes(b"dirty evidence")
    monkeypatch.setattr(
        "reg2es.models.Reg2es._primary_recovery_required", lambda _path: True
    )

    with pytest.raises(RegistryRecoveryError, match="dirty.*no .LOG1/.LOG2"):
        _prepare_registry_hive(hive)


def test_single_log_recovery_uses_temp_copy_and_preserves_source(
    tmp_path, monkeypatch
) -> None:
    hive = tmp_path / "SYSTEM"
    original = b"dirty evidence"
    hive.write_bytes(original)
    log1 = tmp_path / "SYSTEM.LOG1"
    log1.write_bytes(b"log one")

    monkeypatch.setattr(
        "reg2es.models.Reg2es._primary_recovery_required",
        lambda path: path == hive,
    )

    class FakeLog:
        def __init__(self, primary, log_path):
            self.primary = primary
            self.path = Path(log_path)

        def is_eligible_log(self):
            return True

        def recover_hive(self):
            self.primary.seek(0)
            self.primary.write(b"recovered")
            return 7

    monkeypatch.setattr("reg2es.models.Reg2es.RegistryLog.RegistryLog", FakeLog)

    recovered_path, recovery = _prepare_registry_hive(hive)
    try:
        assert recovery == {
            "applied": True,
            "method": "python-registry.RegistryLog",
            "logs": [str(log1.resolve())],
        }
        assert recovered_path != hive
        assert recovered_path.read_bytes().startswith(b"recovered")
        assert hive.read_bytes() == original
    finally:
        recovered_path.unlink(missing_ok=True)


def test_dual_log_recovery_uses_sequence_order_and_preserves_source(
    tmp_path, monkeypatch
) -> None:
    hive = tmp_path / "SYSTEM"
    original = b"dirty evidence"
    hive.write_bytes(original)
    log1 = tmp_path / "SYSTEM.LOG1"
    log2 = tmp_path / "SYSTEM.LOG2"
    log1.write_bytes(b"log one")
    log2.write_bytes(b"log two")
    calls = []

    monkeypatch.setattr(
        "reg2es.models.Reg2es._primary_recovery_required",
        lambda path: path == hive,
    )

    class FakeLog:
        def __init__(self, primary, log_path):
            self.primary = primary
            self.path = Path(log_path)
            self.sequence = 20 if self.path == log1 else 10

        def is_eligible_log(self):
            return True

        def is_starting_log(self, other):
            return self.sequence < other.sequence

        def recover_hive(self):
            calls.append(("start", self.path.name))
            self.primary.seek(0)
            self.primary.write(b"recovered")
            return self.sequence

        def reload_primary_regf(self):
            calls.append(("reload", self.path.name))

        def recover_hive_continue(self, expected_sequence):
            calls.append(("continue", self.path.name, expected_sequence))
            return self.sequence

    monkeypatch.setattr("reg2es.models.Reg2es.RegistryLog.RegistryLog", FakeLog)

    recovered_path, recovery = _prepare_registry_hive(hive)
    try:
        assert calls == [
            ("start", "SYSTEM.LOG2"),
            ("reload", "SYSTEM.LOG1"),
            ("continue", "SYSTEM.LOG1", 11),
        ]
        assert recovery == {
            "applied": True,
            "method": "python-registry.RegistryLog",
            "logs": [str(log2.resolve()), str(log1.resolve())],
        }
        assert recovered_path != hive
        assert recovered_path.read_bytes().startswith(b"recovered")
        assert hive.read_bytes() == original
    finally:
        recovered_path.unlink(missing_ok=True)


def test_unsupported_old_log_advises_external_recovery_and_cleans_temp(
    tmp_path, monkeypatch
) -> None:
    from Registry import RegistryParse

    hive = tmp_path / "SYSTEM"
    hive.write_bytes(b"dirty evidence")
    (tmp_path / "SYSTEM.LOG1").write_bytes(b"old log")
    monkeypatch.setattr(
        "reg2es.models.Reg2es._primary_recovery_required", lambda _path: True
    )

    real_named_temporary_file = __import__("tempfile").NamedTemporaryFile

    def temporary_in_test_dir(**kwargs):
        return real_named_temporary_file(dir=tmp_path, **kwargs)

    monkeypatch.setattr(
        "reg2es.models.Reg2es.tempfile.NamedTemporaryFile", temporary_in_test_dir
    )

    def reject_old_log(_primary, _log_path):
        raise RegistryParse.NotSupportedException("Old transaction log")

    monkeypatch.setattr("reg2es.models.Reg2es.RegistryLog.RegistryLog", reject_old_log)

    with pytest.raises(RegistryRecoveryError, match=r"rla\.exe"):
        _prepare_registry_hive(hive)

    assert list(tmp_path.glob("reg2es-recovered-*.hive")) == []
    assert hive.read_bytes() == b"dirty evidence"


def test_dataset_excludes_logs_and_removes_recovered_temp(
    tmp_path, monkeypatch
) -> None:
    hive = tmp_path / "SYSTEM"
    transaction_log = tmp_path / "SYSTEM.LOG1"
    recovered = tmp_path / "recovered.hive"
    hive.write_bytes(b"regf")
    for path in (transaction_log, recovered):
        path.write_bytes(b"data")
    registry = MagicMock()

    prepare = MagicMock(
        return_value=(recovered, {"applied": True, "logs": [str(transaction_log)]})
    )
    monkeypatch.setattr("reg2es.models.Reg2es._prepare_registry_hive", prepare)
    monkeypatch.setattr(
        "reg2es.models.Reg2es.Registry.Registry", lambda _path: registry
    )
    monkeypatch.setattr(
        "reg2es.models.Reg2es.detect_hive_type", lambda _reg, _path: "SYSTEM"
    )

    dataset = _build_hive_dataset([transaction_log, hive])
    assert prepare.call_args_list == [((hive,),)]
    assert dataset["SYSTEM"][0][0] == hive

    _close_parsers(dataset)
    assert not recovered.exists()
    assert hive.exists()
    assert transaction_log.exists()


def test_dataset_rejects_transaction_logs_without_primary(tmp_path) -> None:
    transaction_log = tmp_path / "SYSTEM.LOG1"
    transaction_log.write_bytes(b"log")

    with pytest.raises(RegistryRecoveryError, match="No primary registry hive"):
        _build_hive_dataset([transaction_log])

def test_dataset_continues_after_bad_hive_and_records_parse_failure(tmp_path, monkeypatch):
    paths = [tmp_path / name for name in ("01-SYSTEM", "02-BAD", "03-SOFTWARE")]
    for path in paths:
        path.write_bytes(b"regf test")
    monkeypatch.setattr(
        "reg2es.models.Reg2es._prepare_registry_hive",
        lambda path: (path, None),
    )

    def parse(path):
        if Path(path).name == "02-BAD":
            raise ValueError("corrupt hive")
        return MagicMock()

    monkeypatch.setattr("reg2es.models.Reg2es.Registry.Registry", parse)
    monkeypatch.setattr(
        "reg2es.models.Reg2es.detect_hive_type",
        lambda _reg, path: "SYSTEM" if path.name == "01-SYSTEM" else "SOFTWARE",
    )
    errors = []
    dataset = _build_hive_dataset(paths, errors, "continue")

    assert [path.name for entries in dataset.values() for path, _reg in entries] == [
        "01-SYSTEM", "03-SOFTWARE",
    ]
    assert errors == [{
        "hive_path": str(paths[1]),
        "error": "ValueError: corrupt hive",
    }]
    _close_parsers(dataset)

    with pytest.raises(ValueError, match="corrupt hive"):
        _build_hive_dataset(paths, [], "raise")

def test_collect_registry_hives_resolves_deduplicates_and_reports_bad_inputs(tmp_path):
    hive = tmp_path / "SYSTEM"
    hive.write_bytes(b"regf test")
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    missing = tmp_path / "missing"
    empty_dir = tmp_path / "empty-dir"
    empty_dir.mkdir()

    paths, errors, notices, protected = collect_registry_hives(
        [hive, hive.parent, empty, missing, empty_dir]
    )

    assert paths == [hive.resolve()]
    assert any("not a registry hive" in error["error"].lower() for error in errors)
    assert any("does not exist" in error["error"].lower() for error in errors)
    assert any("no registry hives found" in error["error"].lower() for error in errors)
    assert notices == []
    assert protected == [hive.resolve(), empty.resolve()]

def test_collect_explicit_hive_protects_recovery_logs(tmp_path):
    hive = tmp_path / "SYSTEM"
    log = tmp_path / "SYSTEM.LOG1"
    hive.write_bytes(b"regf test")
    log.write_bytes(b"transaction log")

    paths, errors, notices, protected = collect_registry_hives([hive])

    assert paths == [hive.resolve()]
    assert errors == []
    assert notices == []
    assert protected == [hive.resolve(), log.resolve()]


@pytest.mark.parametrize("directory_mode", [0, 0o400])
def test_collect_registry_hives_reports_unreadable_descendants_and_files(
    tmp_path, directory_mode
):
    hive = tmp_path / "SYSTEM"
    hive.write_bytes(b"regf readable")
    unreadable_file = tmp_path / "SOFTWARE"
    unreadable_file.write_bytes(b"regf unreadable")
    unreadable_file.chmod(0)
    locked = tmp_path / "locked"
    locked.mkdir()
    hidden_hive = locked / "SECURITY"
    hidden_hive.write_bytes(b"regf hidden")
    nested = locked / "deep"
    nested.mkdir()
    (nested / "SOFTWARE").write_bytes(b"regf hidden")
    locked.chmod(directory_mode)

    try:
        if os.access(locked, os.X_OK):
            pytest.skip("filesystem permissions are bypassed")

        paths, errors, notices, protected = collect_registry_hives([tmp_path])

        assert paths == [hive.resolve()]
        assert notices == []
        assert unreadable_file.resolve() in protected
        assert tmp_path.resolve() in protected
        assert any(
            error["source_file"] == str(unreadable_file.resolve())
            and "cannot read input" in error["error"].lower()
            for error in errors
        )
        assert any(
            error["source_file"] == str(locked.resolve())
            and "cannot inspect input" in error["error"].lower()
            for error in errors
        )
        assert not any(
            "no registry hives found" in error["error"].lower()
            for error in errors
        )
        from reg2es.presenters.Reg2jsonPresenter import Reg2jsonPresenter

        presenter = Reg2jsonPresenter(
            paths, protected_input_paths=protected, input_diagnostics=errors
        )
        presenter._check_output_path(tmp_path.parent / f"{tmp_path.name}.json")
    finally:
        unreadable_file.chmod(0o600)
        locked.chmod(0o700)


def test_recovery_metadata_is_added_to_documents() -> None:
    class ResultsPlugin(BasePlugin):
        __REGHIVE__ = "SYSTEM"

        def run(self):
            result = PluginResult()
            result.custom = {"ok": True}
            yield result

    recovery = {
        "applied": True,
        "method": "python-registry.RegistryLog",
        "logs": ["/host/SYSTEM.LOG1"],
    }
    runner = _runner("results", ResultsPlugin)
    dataset = {
        "SYSTEM": [
            (
                Path("/host/SYSTEM"),
                _fake_registry(_reg2es_recovery=recovery),
            )
        ]
    }
    with patch(
        "reg2es.models.Reg2es._build_hive_dataset",
        return_value=dataset,
    ):
        chunks = list(runner.gen_records())

    assert chunks[0][0]["log"]["file"]["path"] == str(Path("/host/SYSTEM").resolve())
    assert chunks[0][0]["reg2es"]["recovery"] == recovery


@pytest.mark.parametrize(
    ("declared", "hive", "expected"),
    [
        ("ALL", "SYSTEM", True),
        ("SOFTWARE", "software", True),
        (["SOFTWARE", "SAM"], "SAM", True),
        (["SOFTWARE", "SAM"], "SYSTEM", False),
    ],
)
def test_plugin_hive_matching(declared, hive, expected) -> None:
    plugin = type("Plugin", (BasePlugin,), {"__REGHIVE__": declared})
    assert plugin_matches_hive(plugin, hive) is expected


def test_normalize_nested_plugin_data_without_stringifying_objects() -> None:
    class Action:
        def __init__(self):
            self.runas = "SYSTEM"
            self.cmd = "cmd.exe"

    value = {
        "binary": b"\xde\xad",
        "when": datetime(2024, 1, 1, tzinfo=timezone.utc),
        "action": Action(),
        "items": (b"\x01", {"ok": True}),
    }
    normalized = _normalize_value(value)
    assert normalized["binary"] == "dead"
    assert normalized["when"] == "2024-01-01T00:00:00Z"
    assert normalized["action"] == {"runas": "SYSTEM", "cmd": "cmd.exe"}
    assert normalized["items"] == ["01", {"ok": True}]

    with pytest.raises(TypeError, match="Unsupported value type"):
        _normalize_value(object())


def test_plugin_result_conversion_is_ecs_shaped_and_lossless() -> None:
    key = RegistryKeyMock.build("Control\\Test")
    value = RegistryValueMock("Payload", b"\xde\xad", RegBin)
    result = PluginResult(key=key, value=value)
    result.custom = {
        "nested": {"raw": b"\x00\x01"},
        "label": "端末一号",
    }

    document = plugin_result_to_document(
        result,
        "example",
        "SYSTEM",
        "/host/SYSTEM",
    )

    assert document["event"]["action"] == "example"
    assert document["event"]["provider"] == "registry"
    assert document["event"]["module"] == "windows"
    assert document["event"]["dataset"] == "windows.registry"
    assert document["event"]["kind"] == "event"
    assert document["event"]["category"] == ["registry"]
    assert document["event"]["type"] == ["info"]
    assert document["tags"] == ["registry"]
    assert document["registry"]["hive"] == "HKLM"
    assert document["registry"]["key"] == "SYSTEM\\Control\\Test"
    assert document["registry"]["path"] == "HKLM\\SYSTEM\\Control\\Test\\Payload"
    assert document["registry"]["value"] == "Payload"
    assert document["registry"]["data"] == {
        "type": "REG_BINARY",
        "bytes": "3q0=",
    }
    assert base64.b64decode(document["registry"]["data"]["bytes"]) == b"\xde\xad"
    assert document["registry"]["path"] == "HKLM\\SYSTEM\\Control\\Test\\Payload"
    assert document["reg2es"]["value_type"] == result.value_type
    assert document["reg2es"]["value_size"] == 2
    assert document["reg2es"]["value_data"] == "dead"
    assert document["reg2es"]["custom"]["nested"]["raw"] == "0001"
    payload = msgspec.json.encode(document)
    assert "端末一号".encode() in payload
    assert msgspec.json.decode(payload)["reg2es"]["custom"]["label"] == "端末一号"
    assert document["log"]["file"]["path"] == str(Path("/host/SYSTEM").resolve())
    assert document["reg2es"]["source"] == {
        "hive": "SYSTEM",
        "key_path": "\\ROOT\\Control\\Test",
    }


@pytest.mark.parametrize(
    ("tags", "expected"),
    [
        (None, ["registry"]),
        ("host-01, registry, case-42", ["registry", "host-01", "case-42"]),
        (["host-01", "registry", "host-01"], ["registry", "host-01"]),
        ((" host-01 ", "", "case-42"), ["registry", "host-01", "case-42"]),
    ],
)
def test_registry_tags_normalize_and_deduplicate(tags, expected) -> None:
    document = plugin_result_to_document(
        PluginResult(), "example", "SYSTEM", "/host/SYSTEM", tags
    )
    assert document["tags"] == expected


def test_datetime_normalization_uses_z_for_utc_and_preserves_other_offsets() -> None:
    utc = datetime(2015, 10, 30, 7, 24, 57, 814133, tzinfo=timezone.utc)
    assert _normalize_value(utc) == "2015-10-30T07:24:57.814133Z"
    assert _timestamp_to_iso(utc) == "2015-10-30T07:24:57.814133Z"
    assert _timestamp_to_iso(utc.timestamp()) == "2015-10-30T07:24:57.814133Z"
    naive = datetime(2015, 10, 30, 7, 24, 57, 814133)
    assert _normalize_value(naive) == "2015-10-30T07:24:57.814133"
    assert _timestamp_to_iso(naive) is None
    plus_nine = datetime(2026, 10, 2, 13, tzinfo=timezone(timedelta(hours=9)))
    assert _normalize_value(plus_nine) == "2026-10-02T13:00:00+09:00"
    assert _timestamp_to_iso(plus_nine) == "2026-10-02T04:00:00Z"
    result = PluginResult()
    result.set_event_time(plus_nine, source="test", meaning="test")
    document = plugin_result_to_document(result, "example", "SYSTEM", "-")
    assert document["@timestamp"] == "2026-10-02T04:00:00Z"
    assert document["reg2es"]["timestamp"]["raw"] == "2026-10-02T13:00:00+09:00"
    assert result.event_time == plus_nine


@pytest.mark.parametrize(
    ("original", "expected"),
    [
        (
            datetime(2026, 10, 2, 0, 30, 0, 814133, tzinfo=timezone(timedelta(hours=9))),
            "2026-10-01T15:30:00.814133Z",
        ),
        (
            datetime(2026, 10, 2, 23, 30, 0, 814133, tzinfo=timezone(timedelta(hours=-5))),
            "2026-10-03T04:30:00.814133Z",
        ),
    ],
)
def test_event_timestamp_is_utc_while_original_offset_and_precision_are_preserved(
    original, expected
) -> None:
    result = PluginResult()
    result.mtime = 100.25
    result.custom = {"original_event_time": original}
    result.set_event_time(
        original, source="artifact", meaning="execution", precision="microseconds"
    )
    document = plugin_result_to_document(result, "example", "SYSTEM", "-")
    assert document["@timestamp"] == expected
    assert document["reg2es"]["timestamp"] == {
        "source": "artifact",
        "meaning": "execution",
        "precision": "microseconds",
        "fallback_reason": None,
        "raw": original.isoformat(),
    }
    assert document["reg2es"]["custom"]["original_event_time"] == original.isoformat()
    assert document["reg2es"]["timestamps"]["modified"] == 100.25
    assert document["reg2es"]["timestamp_iso"]["modified"] == (
        "1970-01-01T00:01:40.250000Z"
    )
    assert result.event_time == original


def test_recentdocs_promotes_decoded_name_to_ecs_file_field() -> None:
    result = PluginResult()
    result.path = "ROOT\\Software\\Microsoft\\Windows\\RecentDocs"
    result.custom = {"docname": "report.pdf"}

    document = plugin_result_to_document(
        result,
        "recentdocs",
        "NTUSER.DAT",
        "/host/NTUSER.DAT",
    )

    assert document["file"] == {"name": "report.pdf"}


def test_ecs_document_omits_unknown_timestamp() -> None:
    result = PluginResult()
    result.path = "ROOT\\Software\\Example"

    document = plugin_result_to_document(
        result,
        "example",
        "NTUSER.DAT",
        "/host/NTUSER.DAT",
    )

    assert "@timestamp" not in document
    assert document["registry"] == {
        "hive": "HKCU",
        "key": "Software\\Example",
        "path": "HKCU\\Software\\Example",
    }

@pytest.mark.parametrize(
    ("value_type", "value", "expected_type", "expected_strings"),
    [
        ("RegSZ", "text", "REG_SZ", ["text"]),
        ("RegExpandSZ", "%TEMP%", "REG_EXPAND_SZ", ["%TEMP%"]),
        ("RegMultiSZ", ["first", "", "last"], "REG_MULTI_SZ", ["first", "", "last"]),
        ("RegDWord", 42, "REG_DWORD", ["42"]),
        ("RegBigEndian", 0xFFFFFFFF, "REG_DWORD_BIG_ENDIAN", ["4294967295"]),
        ("RegQWord", 2**64 - 1, "REG_QWORD", [str(2**64 - 1)]),
    ],
)
def test_ecs_registry_data_standard_types(value_type, value, expected_type, expected_strings):
    result = PluginResult()
    result.path = "ROOT\\Control\\Test"
    result.value_name = "Value"
    result.value_type = value_type
    result.value_data = value

    document = plugin_result_to_document(result, "example", "SYSTEM", "-")

    assert document["registry"]["data"] == {
        "type": expected_type,
        "strings": expected_strings,
    }

def test_ecs_registry_binary_preserves_empty_bytes_and_unknown_type():
    result = PluginResult()
    result.value_name = "Raw"
    result.value_type = "RegFuture"
    result.value_data = b""

    document = plugin_result_to_document(result, "example", "SYSTEM", "-")

    assert document["registry"]["data"] == {"bytes": ""}
    assert document["reg2es"]["value_type"] == "RegFuture"
    assert document["reg2es"]["value_size"] == 0
    assert document["reg2es"]["value_data"] == ""


def test_artifact_timestamp_precedes_last_write_and_preserves_both() -> None:
    key = RegistryKeyMock.build("Control\\Test")
    result = PluginResult(key=key)
    result.set_event_time(
        datetime(2020, 1, 2, 3, 4, 5, 123456, tzinfo=timezone.utc),
        source="ShutdownTime",
        meaning="shutdown",
        precision="microseconds",
        raw=132_223_214_451_234_560,
    )

    document = plugin_result_to_document(result, "example", "SYSTEM", "/host/SYSTEM")

    assert document["@timestamp"] == "2020-01-02T03:04:05.123456Z"
    assert document["reg2es"]["timestamp"] == {
        "source": "ShutdownTime",
        "meaning": "shutdown",
        "fallback_reason": None,
        "precision": "microseconds",
        "raw": "132223214451234560",
    }
    assert document["reg2es"]["timestamps"]["modified"] == result.mtime
    assert document["reg2es"]["timestamp_iso"]["modified"].endswith("Z")


def test_invalid_artifact_time_falls_back_with_reason() -> None:
    key = RegistryKeyMock.build("Control\\Test")
    result = PluginResult(key=key)
    result.mtime = 145.25
    result.set_event_time(
        datetime(2020, 1, 2, 3, 4, 5),
        source="TypedURLsTime",
        meaning="url_typed",
        precision="microseconds",
    )
    result.mark_timestamp_fallback("invalid_typedurls_time")

    document = plugin_result_to_document(
        result, "typedurls", "NTUSER.DAT", "/host/NTUSER.DAT"
    )

    assert document["@timestamp"] == "1970-01-01T00:02:25.250000Z"
    assert document["reg2es"]["timestamp"]["source"] == "key.last_write"
    assert document["reg2es"]["timestamp"]["meaning"] == "registry_key_modified"
    assert document["reg2es"]["timestamp"]["precision"] == "subsecond"
    assert (
        document["reg2es"]["timestamp"]["fallback_reason"] == "invalid_typedurls_time"
    )


@pytest.mark.parametrize("value", [0, -1, True, float("nan"), float("inf"), 10**1000])
def test_invalid_artifact_time_is_rejected_without_plugin_hint(value) -> None:
    result = PluginResult()
    result.mtime = 100
    result.set_event_time(value, source="test", meaning="test")
    document = plugin_result_to_document(result, "example", "SYSTEM", "-")
    assert document["@timestamp"] == "1970-01-01T00:01:40Z"
    assert document["reg2es"]["timestamp"]["fallback_reason"] == "invalid_event_time"


def test_creation_time_fallback_and_absent_time_have_explicit_reasons() -> None:
    result = PluginResult()
    result.btime = 100
    document = plugin_result_to_document(result, "example", "SYSTEM", "-")
    assert document["reg2es"]["timestamp"]["source"] == "result.btime"
    assert (
        document["reg2es"]["timestamp"]["fallback_reason"] == "last_write_unavailable"
    )
    result.btime = 0
    document = plugin_result_to_document(result, "example", "SYSTEM", "-")
    assert "@timestamp" not in document
    assert document["reg2es"]["timestamp"]["fallback_reason"] == "no_valid_timestamp"


def test_missing_plugin_key_is_not_logged() -> None:
    reg = MagicMock()
    reg.open.side_effect = Registry.RegistryKeyNotFoundException("missing")
    plugin_logger = MagicMock()
    plugin = BasePlugin(reg, plugin_logger, "SYSTEM", "/host/SYSTEM")

    assert plugin.open_key("Control\\Missing") is None
    plugin_logger.assert_not_called()


def test_runner_validates_configuration() -> None:
    with pytest.raises(ValueError, match="error_policy"):
        Reg2es([], error_policy="ignore")
    with pytest.raises(ValueError, match="chunk_size"):
        Reg2es([], chunk_size=0)

def test_public_reg2json_raises_partial_error_with_successful_records(monkeypatch):
    import reg2es

    diagnostics = [{"hive_path": "bad.hive", "error": "ValueError: corrupt"}]

    class Runner:
        errors = diagnostics
        failed_records = 1

        def __init__(self, **kwargs):
            pass

        def gen_records(self):
            yield [{"ok": 1}]

        def close(self):
            pass

    monkeypatch.setattr(reg2es, "Reg2es", Runner)
    with pytest.raises(reg2es.PartialExtractionError) as error:
        reg2es.reg2json("good.hive")
    assert error.value.records == [{"ok": 1}]
    assert error.value.diagnostics == [{
        **diagnostics[0], "source_file": "bad.hive",
    }]
    assert str(error.value) == "Partial extraction: 1 failure(s); output is incomplete."


def test_error_policy_continue_logs_and_raise_propagates(caplog) -> None:
    class FailingPlugin(BasePlugin):
        __REGHIVE__ = "ALL"

        def run(self):
            raise RuntimeError("broken plugin")
            yield  # pragma: no cover - makes this a generator

    def dataset():
        return {"SYSTEM": [(Path("/host/SYSTEM"), _fake_registry())]}

    continuing = _runner("failing", FailingPlugin, error_policy="continue")
    with (
        patch(
            "reg2es.models.Reg2es._build_hive_dataset",
            side_effect=lambda _paths, *_args: dataset(),
        ),
        caplog.at_level(logging.WARNING),
    ):
        assert list(continuing.gen_records()) == []
    assert "failing" in caplog.text

    raising = _runner("failing", FailingPlugin, error_policy="raise")
    with (
        patch(
            "reg2es.models.Reg2es._build_hive_dataset",
            side_effect=lambda _paths, *_args: dataset(),
        ),
        pytest.raises(RuntimeError, match="broken plugin"),
    ):
        list(raising.gen_records())


def _services_with_bad_entry():
    key = RegistryKeyMock.build("ControlSet002\\Services")
    reg = RegistryMock("SYSTEM", "system", key.root())
    reg.set_ccs(2)
    for name in ("GoodBefore", "Bad", "GoodAfter"):
        service = RegistryKeyMock(name, key)
        key.add_child(service)
        value = RegistryValueMock("Start", 2, RegDWord)
        if name == "Bad":
            value.value = MagicMock(side_effect=ValueError("corrupt Start"))
        service.add_value(value)
    return reg


@pytest.mark.parametrize("policy", ["continue", "raise"])
def test_services_runner_reports_entry_failures(policy, monkeypatch):
    from reg2es.plugins.services import Plugin

    reg = _services_with_bad_entry()
    monkeypatch.setattr(
        "reg2es.models.Reg2es._build_hive_dataset",
        lambda _paths, *_args: {"SYSTEM": [(Path("/case/SYSTEM"), reg)]},
    )
    runner = _runner("services", Plugin, chunk_size=1, error_policy=policy)
    records = runner.gen_records()
    assert next(records)[0]["registry"]["key"].endswith("GoodBefore")
    if policy == "raise":
        with pytest.raises(ValueError, match="corrupt Start"):
            list(records)
    else:
        assert list(records)[0][0]["registry"]["key"].endswith("GoodAfter")
    assert runner.successful_records == (1 if policy == "raise" else 2)
    assert runner.failed_records == 1
    assert runner.errors[0] == {
        "plugin": "services", "hive": "SYSTEM", "hive_path": str(Path("/case/SYSTEM")),
        "key": "\\ROOT\\ControlSet002\\Services\\Bad", "value": "Start",
        "error": "ValueError: corrupt Start",
    }


def test_source_path_resolved_once_per_nonempty_plugin_and_hive(tmp_path):
    class ResultsPlugin(BasePlugin):
        __REGHIVE__ = "SYSTEM"

        def run(self):
            if self.reg.empty:
                return
            yield PluginResult()
            yield PluginResult()

    first, second = (tmp_path / name / "SYSTEM" for name in ("first", "second"))
    dataset = {
        "SYSTEM": [
            (first, _fake_registry(empty=False)),
            (tmp_path / "empty", _fake_registry(empty=True)),
            (second, _fake_registry(empty=False)),
        ]
    }
    runner = _runner("first", ResultsPlugin, chunk_size=1)
    runner.plugins.append(("second", ResultsPlugin))
    with (
        patch("reg2es.models.Reg2es._build_hive_dataset", return_value=dataset),
        patch("reg2es.models.Reg2es._resolve_source", wraps=_resolve_source) as resolve,
    ):
        paths = [chunk[0]["log"]["file"]["path"] for chunk in runner.gen_records()]

    calls = [call.args[0] for call in resolve.call_args_list]
    assert calls == [str(first), str(second)] * 2
    assert paths == ([str(first.resolve())] * 2 + [str(second.resolve())] * 2) * 2


@pytest.mark.parametrize("policy", ["continue", "raise"])
def test_source_resolution_error_obeys_record_policy(policy):
    class ResultsPlugin(BasePlugin):
        __REGHIVE__ = "SYSTEM"

        def run(self):
            for name in ("first", "second", "third"):
                result = PluginResult()
                result.path = "ROOT\\Test"
                result.value_name = name
                yield result

    hive = Path("/case/SYSTEM")
    dataset = {"SYSTEM": [(hive, _fake_registry())]}
    runner = _runner("results", ResultsPlugin, error_policy=policy)
    with (
        patch("reg2es.models.Reg2es._build_hive_dataset", return_value=dataset),
        patch(
            "reg2es.models.Reg2es._resolve_source",
            side_effect=[OSError("path unavailable"), _resolve_source(str(hive))],
        ) as resolve,
    ):
        if policy == "raise":
            with pytest.raises(OSError, match="path unavailable"):
                list(runner.gen_records())
            assert resolve.call_count == 1
        else:
            documents = list(runner.gen_records())[0]
            assert [doc["registry"]["value"] for doc in documents] == [
                "second",
                "third",
            ]
            assert resolve.call_count == 2
    assert runner.errors == [
        {
            "plugin": "results",
            "hive": "SYSTEM",
            "hive_path": str(hive),
            "key": "ROOT\\Test",
            "value": "first",
            "error": "OSError: path unavailable",
        }
    ]


@pytest.mark.parametrize("policy", ["continue", "raise"])
def test_conversion_failure_obeys_record_policy(monkeypatch, policy):
    class ResultsPlugin(BasePlugin):
        __REGHIVE__ = "SYSTEM"

        def run(self):
            for data in ("first", object(), "last"):
                result = PluginResult()
                result.path = "ROOT\\Test"
                result.custom = {"data": data}
                yield result

    monkeypatch.setattr(
        "reg2es.models.Reg2es._build_hive_dataset",
        lambda _paths, *_args: {"SYSTEM": [(Path("/case/SYSTEM"), _fake_registry())]},
    )
    runner = _runner("results", ResultsPlugin, error_policy=policy)
    if policy == "raise":
        with pytest.raises(TypeError, match="Unsupported value type"):
            list(runner.gen_records())
    else:
        documents = list(runner.gen_records())[0]
        assert [doc["reg2es"]["custom"]["data"] for doc in documents] == ["first", "last"]
    assert runner.successful_records == (1 if policy == "raise" else 2)
    assert runner.failed_records == 1
    assert runner.errors[0]["plugin"] == "results"


@pytest.mark.parametrize("quiet", [False, True])
def test_jsonl_cli_reports_partial_extraction(tmp_path, monkeypatch, capsys, quiet):
    from reg2es.views.Reg2jsonView import entry_point

    source = tmp_path / "SYSTEM"
    source.write_bytes(b"regf synthetic header")
    destination = tmp_path / "output.jsonl"
    reg = _services_with_bad_entry()
    monkeypatch.setattr(
        "reg2es.models.Reg2es._build_hive_dataset",
        lambda _paths, *_args: {"SYSTEM": [(source, reg)]},
    )
    arguments = ["reg2json", str(source), "-o", str(destination),
                 "--format", "jsonl", "--plugin", "services"]
    if quiet:
        arguments.append("--quiet")
    monkeypatch.setattr("sys.argv", arguments)
    with pytest.raises(SystemExit) as exited:
        entry_point()
    assert exited.value.code == 1
    captured = capsys.readouterr()
    assert (
        "Partial extraction: 2 records written; 0 input failures; "
        "1 extraction failures"
    ) in captured.err
    assert "completed successfully" not in captured.out
    documents = [
        msgspec.json.decode(line) for line in destination.read_bytes().splitlines()
    ]
    assert [doc["registry"]["key"].rsplit("\\", 1)[-1] for doc in documents] == [
        "GoodBefore", "GoodAfter",
    ]


def test_es_cli_reports_partial_extraction(tmp_path, monkeypatch, capsys):
    from reg2es.views.Reg2esView import entry_point

    source = tmp_path / "SYSTEM"
    source.write_bytes(b"regf synthetic header")
    reg = _services_with_bad_entry()
    monkeypatch.setattr(
        "reg2es.models.Reg2es._build_hive_dataset",
        lambda _paths, *_args: {"SYSTEM": [(source, reg)]},
    )
    client = MagicMock()
    client.bulk_indice.side_effect = lambda records, *args: (len(records), [])
    monkeypatch.setattr(
        "reg2es.presenters.Reg2esPresenter.ElasticsearchUtils", lambda **kwargs: client,
    )
    monkeypatch.setattr("sys.argv", ["reg2es", str(source), "--plugin", "services"])
    with pytest.raises(SystemExit) as exited:
        entry_point()
    assert exited.value.code == 1
    captured = capsys.readouterr()
    assert (
        "Partial extraction: 2 records indexed; 0 input failures; "
        "1 extraction failures"
    ) in captured.err
    assert "completed successfully" not in captured.out
    assert "Bulk import completed" not in captured.out
    client.close.assert_called_once()


@pytest.mark.parametrize("hive_name, parser_name, expected", [
    ("SYSTEM", r"C:\case\SYSTEM", r"HKLM\SYSTEM\ControlSet002\Services\GoodBefore"),
    ("SYSTEM", r"C:\case\renamed.hive", r"HKLM\SYSTEM\ControlSet002\Services\GoodBefore"),
    ("NTUSER.DAT", r"C:\case\NTUSER.DAT", r"HKCU\ControlSet002\Services\GoodBefore"),
    ("NTUSER.DAT", "renamed-user.hive", r"HKCU\ControlSet002\Services\GoodBefore"),
    ("UsrClass.DAT", r"C:\case\UsrClass.DAT", r"HKCU\Software\Classes\ControlSet002\Services\GoodBefore"),
    ("UsrClass.DAT", "renamed-classes.hive", r"HKCU\Software\Classes\ControlSet002\Services\GoodBefore"),
])
def test_regtime_paths_are_mounted_once(hive_name, parser_name, expected):
    from reg2es.plugins.regtime import Plugin
    from reg2es.plugins.services import Plugin as ServicesPlugin

    reg = _services_with_bad_entry()
    reg._hive_name = parser_name
    timeline = list(Plugin(reg, MagicMock(), hive_name, parser_name).run())
    result = next(result for result in timeline if result.key_name == "GoodBefore")
    assert result.path == "\\ROOT\\ControlSet002\\Services\\GoodBefore"
    document = plugin_result_to_document(result, "regtime", hive_name, parser_name)
    assert document["registry"]["path"] == expected
    root_doc = plugin_result_to_document(timeline[0], "regtime", hive_name, parser_name)
    assert "ROOT" not in root_doc["registry"]["path"]
    if hive_name == "SYSTEM":
        service = next(ServicesPlugin(reg, MagicMock(), hive_name, parser_name).run())
        service_doc = plugin_result_to_document(service, "services", hive_name, parser_name)
        assert document["registry"] == service_doc["registry"]


def test_records_are_chunked_once_with_final_remainder() -> None:
    class ResultsPlugin(BasePlugin):
        __REGHIVE__ = "ALL"

        def run(self):
            for index in range(5):
                result = PluginResult()
                result.custom = {"index": index}
                yield result

    runner = _runner("results", ResultsPlugin, chunk_size=2)
    dataset = {"SYSTEM": [(Path("/host/SYSTEM"), _fake_registry())]}
    with patch(
        "reg2es.models.Reg2es._build_hive_dataset",
        return_value=dataset,
    ):
        chunks = list(runner.gen_records())

    assert [len(chunk) for chunk in chunks] == [2, 2, 1]
    assert [
        document["reg2es"]["custom"]["index"] for chunk in chunks for document in chunk
    ] == list(range(5))
    assert dataset == {}


def test_declared_hive_order_and_state_are_isolated_between_datasets(
    monkeypatch,
) -> None:
    from reg2es.plugins.localgroups import Plugin as LocalGroups

    calls = []

    def fake_run(self):
        marker = self.reg.marker
        calls.append((marker, self.hive_name))
        if self.hive_name == "SOFTWARE":
            self.user_profile_list.append(marker)
            return
        result = PluginResult()
        result.custom = {"profiles": list(self.user_profile_list)}
        yield result

    monkeypatch.setattr(LocalGroups, "run", fake_run)
    monkeypatch.setattr(LocalGroups, "user_profile_list", ["stale"])

    def dataset(marker):
        software = _fake_registry(marker=marker)
        sam = _fake_registry(marker=marker)
        return {
            "SAM": [(Path(f"/{marker}/SAM"), sam)],
            "SOFTWARE": [(Path(f"/{marker}/SOFTWARE"), software)],
        }

    runner = _runner("localgroups", LocalGroups)
    with patch(
        "reg2es.models.Reg2es._build_hive_dataset",
        side_effect=[dataset("first"), dataset("second")],
    ):
        first = list(runner.gen_records())
        second = list(runner.gen_records())

    assert calls == [
        ("first", "SOFTWARE"),
        ("first", "SAM"),
        ("second", "SOFTWARE"),
        ("second", "SAM"),
    ]
    assert first[0][0]["reg2es"]["custom"]["profiles"] == ["first"]
    assert second[0][0]["reg2es"]["custom"]["profiles"] == ["second"]


def test_closing_partial_generator_releases_dataset() -> None:
    class ResultsPlugin(BasePlugin):
        __REGHIVE__ = "ALL"

        def run(self):
            yield PluginResult()
            yield PluginResult()

    dataset = {"SYSTEM": [(Path("/host/SYSTEM"), _fake_registry())]}
    runner = _runner("results", ResultsPlugin, chunk_size=1)
    with patch(
        "reg2es.models.Reg2es._build_hive_dataset",
        return_value=dataset,
    ):
        records = runner.gen_records()
        next(records)
        records.close()

    assert dataset == {}
