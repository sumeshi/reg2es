# This file is derived from regrippy (https://github.com/airbus-cert/regrippy)
# commit 32e3ab3243415b7bf46f812d933f4d29862e3046 (v2.0.3), licensed under Apache-2.0.
# Modifications: imports adapted to reg2es.plugins; unused CLI display helpers removed.

import struct

from Registry import Registry

from reg2es.plugins import BasePlugin, PluginResult, filetime_to_datetime


def _dynamic_filetime(raw, offset):
    """Decode a DynamicInfo FILETIME at a documented offset."""
    if (
        not isinstance(raw, (bytes, bytearray))
        or len(raw) not in (28, 36)
        or len(raw) < offset + 8
    ):
        return None
    value = struct.unpack_from("<Q", raw, offset)[0]
    # Reuse the shared converter so sentinel and out-of-range values are
    # rejected without raising and aborting the whole plugin run.
    return filetime_to_datetime(value)


class Plugin(BasePlugin):
    """Retrieves all Scheduled Tasks in the registry cache"""

    __REGHIVE__ = "SOFTWARE"

    def run(self):
        with self.recover(
            r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache", stage="subkeys"
        ):
            k = self.open_key(r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache")
            if not k:
                return

            version_k = self.open_key(r"Microsoft\Windows NT\CurrentVersion")
            if not version_k:
                return

            current_build = int(self.get_value(version_k, "CurrentBuild").value())
            task_prefix = "%WINDIR%"
            if current_build >= 6002:
                # Since Windows Vista (Task Scheduler 2.0), tasks are stored in %System32%
                task_prefix = "%System32%"

            children = self.read_subkeys(k)
            run_types = {}
            for category_name in ("Boot", "Logon", "Maintenance", "Plain"):
                with self.recover(k, category_name, stage="subkeys"):
                    try:
                        category = self.get_subkey(k, category_name, children)
                    except Registry.RegistryKeyNotFoundException:
                        continue
                    for guid, _ in self.read_subkeys(category):
                        # Preserve the category priority and native name spelling.
                        run_types.setdefault(guid.lower(), category_name)

            tasks_key = self.get_subkey(k, "Tasks", children)
            for task in tasks_key.subkeys():
                with self.recover(task):
                    runtype = run_types.get(task.name().lower(), "N/A")
                    r = PluginResult(key=task)
                    task_values = self.read_values(task)
                    actions = RegistryAction(None, None)
                    actions_raw = None
                    with self.recover(task, "Actions", stage="value"):
                        action_value = self._find_optional(task, "Actions", task_values)
                        if action_value is not None:
                            try:
                                actions_raw = action_value.value()
                            except Exception:
                                try:
                                    actions_raw = action_value.raw_data()
                                except Exception:
                                    pass
                                raise
                            actions = RegistryAction.from_binary(actions_raw)
                            actions_raw = None
                    r.custom = {
                        "RunType": runtype,
                        "Path": f"{task_prefix}\\Tasks{self.get_value(task, 'Path', task_values).value()}",
                        "Actions": actions,
                        "Source": self._optional_value(task, "Source", task_values),
                        "Author": self._optional_value(task, "Author", task_values),
                        "Description": self._optional_value(
                            task, "Description", task_values
                        ),
                    }
                    if actions_raw is not None:
                        r.custom["Actions_raw"] = actions_raw
                    dynamic = None
                    with self.recover(task, "DynamicInfo", stage="value"):
                        dynamic_value = self._find_optional(
                            task, "DynamicInfo", task_values
                        )
                        if dynamic_value is not None:
                            try:
                                dynamic = dynamic_value.value()
                            except Exception:
                                try:
                                    dynamic = dynamic_value.raw_data()
                                except Exception:
                                    pass
                                raise
                    # TaskCache DynamicInfo is documented as 28/36 bytes: creation at
                    # offset 4, last start at 12, and last stop at 28 for the 36-byte
                    # form.  Last start represents the latest execution when present;
                    # creation is the meaningful fallback for a never-run task.
                    start = _dynamic_filetime(dynamic, 12)
                    created = _dynamic_filetime(dynamic, 4)
                    stopped = (
                        _dynamic_filetime(dynamic, 28)
                        if isinstance(dynamic, (bytes, bytearray))
                        and len(dynamic) == 36
                        else None
                    )
                    r.custom["DynamicInfo"] = {
                        "raw": dynamic,
                        "length": (
                            len(dynamic)
                            if isinstance(dynamic, (bytes, bytearray))
                            else None
                        ),
                        "last_start": start[1] if start else None,
                        "created": created[1] if created else None,
                        "last_stop": stopped[1] if stopped else None,
                    }
                    if start:
                        r.set_event_time(
                            start[0],
                            source="TaskCache.DynamicInfo.last_start",
                            meaning="scheduled_task_last_run",
                            precision="microseconds",
                            raw=start[1],
                        )
                    elif created:
                        r.set_event_time(
                            created[0],
                            source="TaskCache.DynamicInfo.created",
                            meaning="scheduled_task_created",
                            precision="microseconds",
                            raw=created[1],
                        )
                    elif dynamic is None:
                        r.mark_timestamp_fallback("taskcache_dynamicinfo_missing")
                    else:
                        r.mark_timestamp_fallback(
                            "taskcache_dynamicinfo_invalid_filetime"
                        )
                        self.warning(
                            f"plugin=tasks hive={self.hive_name} path={self.hive_path} "
                            f"invalid DynamicInfo for {task.name()}"
                        )
                    yield r

    def _find_optional(self, key, name, values):
        try:
            return self.get_value(key, name, values)
        except Registry.RegistryValueNotFoundException:
            return None

    def _optional_value(self, key, name, values):
        with self.recover(key, name, stage="value"):
            value = self._find_optional(key, name, values)
            if value is not None:
                return value.value()
        return None


class RegistryAction(object):
    def __init__(self, runas, cmd, action_id=None, working_directory=None):
        self.runas = runas
        self.cmd = cmd
        if action_id:
            self.action_id = action_id
        if working_directory:
            self.working_directory = working_directory

    def __str__(self):
        return f"RegistryAction<runas={self.runas}, cmd={self.cmd}>"

    @staticmethod
    def _read_utf16_field(binary, offset):
        """Read a byte-length-prefixed UTF-16LE field."""
        if offset + 4 > len(binary):
            raise ValueError("truncated task action field length")
        field_len = int.from_bytes(binary[offset : offset + 4], byteorder="little")
        offset += 4
        field_end = offset + field_len
        if field_len % 2 or field_end > len(binary):
            raise ValueError("invalid task action UTF-16 field length")
        return binary[offset:field_end].decode("utf-16-le"), field_end

    @staticmethod
    def from_binary(binary):
        # First two bytes seem to be some kind of version header
        # - 3: enriched information with user + action
        # - 1: base information with action only
        # whichever the version somewhere later in the structure the following two-byte pattern
        # appears:
        # - 0x66 0x66 (in ASCII "ff"): task runs an executable
        # - 0x77 0x77 (in ASCII "ww"): task performs some other action
        if len(binary) < 2:
            raise ValueError("truncated task action version")
        struct_version = int.from_bytes(binary[0:2], byteorder="little")

        if struct_version == 1:
            # struct:
            # - 2 bytes: little-endian version header
            # - 2 bytes: action flag ("ff" or "ww")
            if len(binary) < 4:
                raise ValueError("truncated task action type")
            action_type = binary[2:4].decode("ascii")
            if action_type == "ff":
                # struct for "ff" action flag:
                # - 4 bytes: apparently always 0
                # - 4 bytes: unknown; looks like a little-endian int
                # - n bytes: utf-16-le string
                # - 4 bytes: zero padding
                if len(binary) < 18:  # Header, one UTF-16 code unit and padding.
                    raise ValueError("truncated task action command")
                cmd = binary[12:-4].decode("utf-16-le")
                return RegistryAction("", cmd)
            # if action_type == "ww": # currently not parsed

        if struct_version == 3:
            name, offset = RegistryAction._read_utf16_field(binary, 2)
            if offset + 2 > len(binary):
                raise ValueError("truncated task action type")
            action_type = binary[offset : offset + 2].decode("ascii")
            cmd = None
            offset += 2

            if action_type == "ff":
                action_id, offset = RegistryAction._read_utf16_field(binary, offset)
                cmd, offset = RegistryAction._read_utf16_field(binary, offset)
                args, offset = RegistryAction._read_utf16_field(binary, offset)
                working_directory, offset = RegistryAction._read_utf16_field(
                    binary, offset
                )
                if args:
                    cmd += " " + args
                return RegistryAction(name, cmd, action_id, working_directory)

            return RegistryAction(name, cmd)

        return RegistryAction("REGRIPPY_UNSUPPORTED", "REGRIPPY_UNSUPPORTED")
