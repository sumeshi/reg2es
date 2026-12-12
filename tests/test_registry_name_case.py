"""Native Registry comparisons preserve the spelling of the source evidence."""

import struct

import pytest

from reg2es import reg2json
from tests.test_complex_plugin_recovery import FILETIME
from tests.test_mru_recovery import PATHS
from tests.test_other_plugin_recovery import dword, sz, write_hive


def test_shutdown_and_system_info_match_mixed_case_values(tmp_path):
    interface = r"ControlSet001\Services\Tcpip\Parameters\Interfaces\adapter"
    source = write_hive(
        tmp_path,
        "SYSTEM",
        [
            ("Select", [dword("Current", 1)]),
            (
                r"ControlSet001\Control\Windows",
                [("shutdowntime", 3, struct.pack("<Q", FILETIME))],
            ),
            (
                r"ControlSet001\Control\ComputerName\ComputerName",
                [sz("COMPUTERNAME", "Workstation")],
            ),
            (
                interface,
                [sz("ipaddress", "192.0.2.1"), sz("dHCPipAddress", "192.0.2.2")],
            ),
        ],
    )
    docs = reg2json(source, plugin_names=["lastshutdown", "systeminfo"])
    shutdown = [doc for doc in docs if doc["registry"]["value"] == "shutdowntime"]
    assert {doc["event"]["action"] for doc in shutdown} == {
        "systeminfo",
        "lastshutdown",
    }
    assert all(
        doc["reg2es"]["timestamp"]["source"] == "ShutdownTime" for doc in shutdown
    )
    assert [doc["registry"]["value"] for doc in docs] == [
        "shutdowntime",
        "COMPUTERNAME",
        "shutdowntime",
        "ipaddress",
        "dHCPipAddress",
    ]


def test_software_filters_preserve_original_names(tmp_path):
    version = r"Microsoft\Windows NT\CurrentVersion"
    source = write_hive(
        tmp_path,
        "SOFTWARE",
        [
            (
                version,
                [
                    dword("installDATE", 1704067200),
                    sz("productname", "Windows"),
                    sz("registeredowner", "Owner"),
                ],
            ),
            (
                version + r"\ProfileList\S-1-5-21-1",
                [sz("profileimagepath", r"C:\Users\Alice")],
            ),
            (
                r"Microsoft\Windows\CurrentVersion\Authentication\LogonUI",
                [
                    sz("lastloggedonuser", "Alice"),
                    sz("LastLoggedOnPROVIDER", "exclude"),
                ],
            ),
        ],
    )
    docs = reg2json(source, plugin_names=["systeminfo", "usersids", "lastloggedon"])
    assert [doc["registry"]["value"] for doc in docs] == [
        "installDATE",
        "productname",
        "registeredowner",
        "profileimagepath",
        "lastloggedonuser",
    ]
    assert docs[0]["reg2es"]["timestamp"]["source"] == "InstallDate"
    assert docs[3]["reg2es"]["custom"]["value"] == "Alice:\tS-1-5-21-1"


def test_userassist_guid_and_internal_names_are_case_insensitive(tmp_path):
    guid = "{cebff5cd-ace2-4f4f-9178-9926f41749ea}"
    path = (
        rf"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{guid}\count"
    )
    raw = bytearray(72)
    struct.pack_into("<I", raw, 4, 5)
    struct.pack_into("<Q", raw, 60, FILETIME)
    source = write_hive(
        tmp_path,
        "NTUSER.DAT",
        [(path, [("purff.rkr", 3, bytes(raw)), ("hrzr_pgyfrffvba", 3, b"\0" * 4)])],
    )
    entry, internal = reg2json(source, plugin_names=["userassist"])
    assert entry["registry"]["key"] == path
    assert entry["reg2es"]["custom"]["userassist"]["number_of_execs"] == 5
    assert internal["reg2es"]["custom"]["userassist"] == {"name": "ueme_ctlsession"}


def test_sysinternals_and_recentdocs_match_metadata_names(tmp_path):
    source = write_hive(
        tmp_path,
        "NTUSER.DAT",
        [
            (r"Software\Sysinternals\Example", [dword("eulaACCEPTED", 1)]),
            (
                r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
                [
                    ("mrulistex", 3, struct.pack("<II", 1, 0xFFFFFFFF)),
                    ("1", 3, "Report.txt\0".encode("utf-16le")),
                ],
            ),
        ],
    )
    eula, document = reg2json(source, plugin_names=["sysinternals", "recentdocs"])
    assert eula["registry"]["value"] == "eulaACCEPTED"
    assert eula["reg2es"]["value_data"] == 1
    assert document["file"]["name"] == "Report.txt"


@pytest.mark.parametrize("plugin", PATHS)
def test_mru_follows_order_without_changing_original_names(tmp_path, plugin):
    source = write_hive(
        tmp_path,
        "NTUSER.DAT",
        [
            (
                PATHS[plugin],
                [
                    sz("mrulist", "cab"),
                    sz("a", "one"),
                    sz("B", "two"),
                    sz("c", "three"),
                ],
            )
        ],
    )
    docs = reg2json(source, plugin_names=[plugin])
    assert [doc["registry"]["value"] for doc in docs] == ["c", "a", "B"]


def test_kb_and_gpo_match_subkeys_without_rewriting_paths(tmp_path):
    guid = "{aabbccdd-1122-3344-5566-778899aabbcc}"
    history = rf"Microsoft\Windows\CurrentVersion\Group Policy\History\{guid}\0"
    extension = r"Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions"
    packages = r"Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages"
    policy_key = (
        history,
        [sz("DisplayName", "Policy"), sz("FileSysPath", "path"), sz("GPOName", "name")],
    )
    source = write_hive(
        tmp_path,
        "SOFTWARE",
        [
            (extension + "\\" + guid.upper(), [sz("", "Example")]),
            policy_key,
            (packages + r"\package_for_kb123", [dword("CurrentState", 0x70)]),
        ],
    )
    policy, update = reg2json(source, plugin_names=["gpo", "kb"])
    assert policy["registry"]["key"].endswith(history)
    assert policy["reg2es"]["custom"]["Extension"] == "Example"
    assert update["reg2es"]["custom"]["kb"] == "kb123"

    # The same GUID in a second hive may not have a registered extension.
    second = write_hive(tmp_path, "SOFTWARE", [policy_key])
    (policy,) = reg2json(second, plugin_names=["gpo"])
    assert policy["reg2es"]["custom"]["Extension"] == guid
