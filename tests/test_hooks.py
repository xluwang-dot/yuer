"""Hook action whitelist (declarative; never runs scripts from the package)."""

from __future__ import annotations

import unittest

from yuer.core import hooks


class HookPolicyTests(unittest.TestCase):
    def test_allowed_postinstall(self) -> None:
        for action in ("ldconfig", "install-info", "make-ca", "fc-cache",
                       "icon-cache", "desktop-db", "mime-db", "pixbuf-loaders",
                       "immodules", "daemon-reload", "hwdb"):
            self.assertIsNone(hooks.check(action, "postinstall"), action)

    def test_allowed_preremove(self) -> None:
        for action in ("install-info-remove", "ldconfig", "fc-cache",
                       "icon-cache", "desktop-db", "mime-db",
                       "pixbuf-loaders", "immodules", "daemon-reload"):
            self.assertIsNone(hooks.check(action, "preremove"), action)

    def test_wrong_phase(self) -> None:
        self.assertIn("not allowed", hooks.check("install-info", "preremove"))
        self.assertIn("not allowed", hooks.check("install-info-remove", "postinstall"))
        self.assertIn("not allowed", hooks.check("make-ca", "preremove"))

    def test_unknown_action(self) -> None:
        self.assertIn("unknown action", hooks.check("rm -rf /", "postinstall"))
        self.assertIn("unknown action", hooks.check("exec", "preremove"))

    def test_empty_or_non_string(self) -> None:
        self.assertIsNotNone(hooks.check("", "postinstall"))
        self.assertIsNotNone(hooks.check(None, "postinstall"))  # type: ignore[arg-type]

    def test_preinstall_is_optional_phase(self) -> None:
        self.assertNotIn("preinstall", hooks.HOOK_PHASES)
        self.assertIn("preinstall", hooks.OPTIONAL_PHASES)
        self.assertIn("preinstall", hooks.ALL_PHASES)
        # there are no preinstall actions yet: no action is allowed in that phase.
        self.assertIn("not allowed", hooks.check("ldconfig", "preinstall"))


if __name__ == "__main__":
    unittest.main()
