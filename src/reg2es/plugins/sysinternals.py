# This file is derived from regrippy (https://github.com/airbus-cert/regrippy)
# commit 32e3ab3243415b7bf46f812d933f4d29862e3046 (v2.0.3), licensed under Apache-2.0.
# Modifications: imports adapted to reg2es.plugins; unused CLI display helpers removed.

from reg2es.plugins import BasePlugin, PluginResult


class Plugin(BasePlugin):
    """Searches for Sysinternal EulaAccepted keys"""

    __REGHIVE__ = "NTUSER.DAT"

    def run(self):
        path = "Software\\Sysinternals"
        with self.recover(path, stage="subkeys"):
            key = self.open_key(r"Software\Sysinternals")
            if not key:
                return

            for subkey in key.subkeys():
                with self.recover(subkey):
                    eula = None
                    for name, v in self.read_values(subkey):
                        if name.lower() == "eulaaccepted":
                            eula = v
                            break

                    res = PluginResult(key=subkey, value=eula)
                    yield res
