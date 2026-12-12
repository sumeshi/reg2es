# This file is derived from regrippy (https://github.com/airbus-cert/regrippy)
# commit 32e3ab3243415b7bf46f812d933f4d29862e3046 (v2.0.3), licensed under Apache-2.0.
# Modifications: imports adapted to reg2es.plugins; unused CLI display helpers
# removed; recover independent entries and report local read failures.

from reg2es.plugins import BasePlugin, PluginResult


class Plugin(BasePlugin):
    """Gets the name of the last logged-on user"""

    __REGHIVE__ = "SOFTWARE"

    def run(self):
        path = r"Microsoft\Windows\CurrentVersion\Authentication\LogonUI"
        with self.recover(path, stage="values"):
            key = self.open_key(path)
            if not key:
                return
            for value in key.values():
                with self.recover(key, value):
                    name = value.name().lower()
                    if (
                        name.startswith("lastloggedon")
                        and name != "lastloggedonprovider"
                    ):
                        yield PluginResult(key=key, value=value)
