"""Configuration tests (t0019: workspace_dir based config v1)."""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest

from yuer import __version__, cli, config
from yuer.core.jsonio import atomic_write_json
from yuer.core.paths import Paths


class ConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = self.tmp.name
        self.paths = Paths(self.root)

    def _write(self, doc) -> str:
        target = config.config_path(self.paths)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, "w", encoding="utf-8") as fh:
            if isinstance(doc, str):
                fh.write(doc)
            else:
                atomic_write_json(target, doc, mode=0o644)
        return target

    # ---- defaults ----
    def test_defaults_are_root_relative(self) -> None:
        doc = config.defaults(self.paths)
        self.assertEqual(doc["config_schema"], 1)
        self.assertEqual(doc["repo"], "")
        self.assertEqual(
            doc["workspace_dir"],
            os.path.join(self.root, "root", "yuer_workspace"),
        )

    def test_missing_file_falls_back_to_defaults(self) -> None:
        self.assertEqual(config.load(self.paths), config.defaults(self.paths))

    def test_user_config_overrides_repo_and_workspace(self) -> None:
        self._write({
            "config_schema": 1,
            "repo": " http://repo.example/chunos ",
            "workspace_dir": "/srv/yuer-work",
        })
        doc = config.load(self.paths)
        self.assertEqual(doc["repo"], "http://repo.example/chunos")
        self.assertEqual(doc["workspace_dir"], "/srv/yuer-work")

    def test_relative_workspace_is_root_relative(self) -> None:
        self._write({"workspace_dir": "work/ws"})
        doc = config.load(self.paths)
        self.assertEqual(doc["workspace_dir"],
                         os.path.join(self.root, "work", "ws"))

    def test_unknown_keys_ignored(self) -> None:
        self._write({"new_key": 1})
        self.assertEqual(config.load(self.paths), config.defaults(self.paths))

    def test_broken_json_is_error(self) -> None:
        self._write("{ bad json")
        with self.assertRaises(config.ConfigError):
            config.load(self.paths)

    def test_bad_types_and_schema_are_errors(self) -> None:
        self._write({"repo": 1})
        with self.assertRaises(config.ConfigError):
            config.load(self.paths)
        self._write({"workspace_dir": ""})
        with self.assertRaises(config.ConfigError):
            config.load(self.paths)
        self._write({"config_schema": 2})
        with self.assertRaises(config.ConfigError):
            config.load(self.paths)
        self._write("[]")
        with self.assertRaises(config.ConfigError):
            config.load(self.paths)

    # ---- workspace / derived dirs ----
    def test_workspace_dirs(self) -> None:
        dirs = config.workspace_dirs(self.paths)
        base = os.path.join(self.root, "root", "yuer_workspace")
        self.assertEqual(
            dirs,
            {name: os.path.join(base, name)
             for name in ("src", "dest", "release", "script", "work")},
        )

    def test_stage_root_precedence(self) -> None:
        old_env = os.environ.pop("YUER_STAGE", None)
        self.addCleanup(
            lambda: os.environ.__setitem__("YUER_STAGE", old_env)
            if old_env is not None else os.environ.pop("YUER_STAGE", None)
        )
        self.assertEqual(config.stage_root("/tmp/x"), "/tmp/x")
        self.assertEqual(
            config.stage_root(None, self.root),
            os.path.join(self.root, "root", "yuer_workspace", "dest"),
        )
        self._write({"workspace_dir": "ws"})
        self.assertEqual(
            config.stage_root(None, self.root),
            os.path.join(self.root, "ws", "dest"),
        )
        os.environ["YUER_STAGE"] = "/tmp/stage"
        self.assertEqual(config.stage_root(None, self.root), "/tmp/stage")

    def test_out_and_work_dirs(self) -> None:
        self.assertEqual(
            config.out_dir(None, self.root),
            os.path.join(self.root, "root", "yuer_workspace", "release"),
        )
        self.assertEqual(config.out_dir("/tmp/o", self.root), "/tmp/o")
        self.assertEqual(
            config.work_dir(None, self.root),
            os.path.join(self.root, "root", "yuer_workspace", "work"),
        )
        self.assertEqual(config.work_dir("/tmp/w", self.root), "/tmp/w")

    def test_cli_version(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            with self.assertRaises(SystemExit) as caught:
                cli.main(["--version"])
        self.assertEqual(caught.exception.code, 0)
        self.assertIn(f"yuer {__version__}", buf.getvalue())

    def test_split_name_version(self) -> None:
        self.assertEqual(config.split_name_version("bison-3.8.2"), ("bison", "3.8.2"))
        self.assertEqual(config.split_name_version("util-linux-2.42.2"), ("util-linux", "2.42.2"))
        self.assertEqual(config.split_name_version("foo-1.0-rc1"), ("foo", "1.0-rc1"))
        self.assertEqual(config.split_name_version("gcc-16.2.0/"), ("gcc", "16.2.0"))
        with self.assertRaises(config.ConfigError):
            config.split_name_version("bison")

    def test_legacy_workdirs(self) -> None:
        dirs = config.workdirs(self.paths)
        base = os.path.join(self.root, "root", "yuer_workspace")
        self.assertEqual(dirs["src"], os.path.join(base, "src"))
        self.assertEqual(dirs["build"], os.path.join(base, "dest"))
        self.assertTrue(os.path.isdir(dirs["src"]))
        self.assertTrue(os.path.isdir(dirs["build"]))


if __name__ == "__main__":
    unittest.main()
