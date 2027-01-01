"""t0008 tests: hook validation, trigger evaluation, hook actions, CLI prompts."""

from __future__ import annotations

import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from unittest import mock

from yuer import cli, hookrun, pack as packer, triggers
from yuer import install as installer
from yuer.core import chunfile, hooks, manifest as mf
from yuer.core.errors import InstallError, PreconditionError, UsageError
from yuer.core.paths import Paths


def make_stage(base: str, files: dict[str, bytes]) -> str:
    stage = tempfile.mkdtemp(prefix="stage-", dir=base)
    for rel, data in files.items():
        full = os.path.join(stage, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "wb") as handle:
            handle.write(data)
        os.chmod(full, 0o644)
    return stage


def manifest_of(path: str) -> dict:
    with chunfile.open_archive(path) as archive:
        member = archive.getmember("manifest.json")
        return json.loads(archive.extractfile(member).read().decode("utf-8"))


class Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.base = self._tmp.name
        self.root = os.path.join(self.base, "root")
        os.makedirs(self.root)
        self.paths = Paths(self.root)
        self.out = os.path.join(self.base, "out")

    def pack(
        self,
        name: str,
        version: str,
        files: dict[str, bytes],
        **kwargs,
    ) -> str:
        stage = make_stage(self.base, files)
        return packer.pack(
            stage,
            name=name,
            version=version,
            out_dir=self.out,
            class_="port",
            **kwargs,
        )

    def cli(self, *argv: str) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = cli.main(["--root", self.root, *argv])
        return rc, out.getvalue(), err.getvalue()

    def write_root_file(self, rel: str, text: str, mode: int = 0o644) -> None:
        full = os.path.join(self.root, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(full, mode)


class ValidationTests(unittest.TestCase):
    def test_valid_checks(self) -> None:
        for entry in (
            "user-exists:sshd",
            "group-exists:sshd",
            "file-exists:/etc/ssh/sshd_config",
            "dir-exists:/var/lib/sshd",
            "command-exists:ssh-keygen",
            "line-in-file:/etc/ssh/sshd_config:PermitRootLogin no",
            "user-in-group:alice:wheel",
            "uid-eq:sshd:50",
        ):
            self.assertIsNone(hooks.validate_entry(entry, "preinstall"), entry)
            self.assertIsNone(hooks.validate_entry(entry, "postinstall"), entry)
            self.assertTrue(hooks.is_check(entry), entry)

    def test_actions_and_checks_do_not_mix_up(self) -> None:
        self.assertTrue(hooks.is_action("udev-reload"))
        self.assertTrue(hooks.is_action("sysusers"))
        self.assertFalse(hooks.is_check("ldconfig"))
        self.assertIn("not allowed", hooks.validate_entry("ldconfig", "preinstall"))
        self.assertIn("not allowed", hooks.validate_entry("user-exists:sshd", "preremove"))
        self.assertIn("unknown check", hooks.validate_entry("nope:value", "preinstall"))
        self.assertIn("unknown action", hooks.validate_entry("nope", "postinstall"))

    def test_invalid_check_arguments(self) -> None:
        for entry in (
            "user-exists:",
            "file-exists:relative/path",
            "dir-exists:/../etc",
            "dir-exists:",
            "command-exists:/bin/sh",
            "line-in-file:/etc/ssh/sshd_config",
            "line-in-file:/etc/ssh/sshd_config:   ",
            "user-in-group:onlyuser",
            "user-in-group:a:b:c",
            "uid-eq:sshd:abc",
            "uid-eq:onlyuser",
        ):
            self.assertIsNotNone(hooks.validate_entry(entry, "preinstall"), entry)

    def test_manifest_rejects_unknown_check(self) -> None:
        with tempfile.TemporaryDirectory() as base:
            stage = make_stage(base, {"usr/bin/x": b"x"})
            with self.assertRaises(packer.PackError):
                packer.pack(
                    stage, name="x", version="1.0", out_dir=base,
                    class_="port", hooks_preinstall=["bogus:thing"],
                )


class TriggerEvalTests(Base):
    def setUp(self) -> None:
        super().setUp()
        self.write_root_file(
            "etc/passwd",
            "root:x:0:0:root:/root:/bin/sh\n"
            "sshd:x:50:50:sshd:/var/lib/sshd:/bin/false\n"
            "alice:x:1001:100:alice:/home/alice:/bin/sh\n",
        )
        self.write_root_file(
            "etc/group",
            "root:x:0:\nsshd:x:50:\nwheel:x:10:alice\n",
        )
        os.makedirs(os.path.join(self.root, "var/lib/sshd"))
        self.write_root_file("etc/ssh/sshd_config", "Port 22\nPermitRootLogin no\n")
        self.write_root_file("usr/bin/ssh-keygen", "#!/bin/sh\n", mode=0o755)
        os.makedirs(os.path.join(self.root, "usr/lib"))
        os.symlink("usr/lib", os.path.join(self.root, "lib"))
        os.symlink("nowhere", os.path.join(self.root, "dangling"))

    def check(self, entry: str) -> list[str]:
        return triggers.evaluate(self.paths, [entry], "preinstall")

    def test_user_group_checks(self) -> None:
        self.assertEqual(self.check("user-exists:sshd"), [])
        self.assertTrue(self.check("user-exists:nope"))
        self.assertEqual(self.check("group-exists:sshd"), [])
        self.assertTrue(self.check("group-exists:nope"))

    def test_path_checks_follow_symlinks(self) -> None:
        self.assertEqual(self.check("file-exists:/etc/ssh/sshd_config"), [])
        self.assertTrue(self.check("file-exists:/var/lib/sshd"))  # directory is not a file
        self.assertEqual(self.check("dir-exists:/var/lib/sshd"), [])
        self.assertEqual(self.check("dir-exists:/lib"), [])  # symlink to dir follows
        self.assertTrue(self.check("dir-exists:/dangling"))
        self.assertTrue(self.check("file-exists:/dangling"))
        self.assertTrue(self.check("dir-exists:/nonexistent/x"))

    def test_command_exists(self) -> None:
        self.assertEqual(self.check("command-exists:ssh-keygen"), [])
        self.assertTrue(self.check("command-exists:nope"))
        self.write_root_file("usr/bin/not-exec", "#!/bin/sh\n", mode=0o644)
        self.assertTrue(self.check("command-exists:not-exec"))

    def test_line_in_file(self) -> None:
        self.assertEqual(self.check("line-in-file:/etc/ssh/sshd_config:PermitRootLogin no"), [])
        self.assertTrue(self.check("line-in-file:/etc/ssh/sshd_config:PermitRootLogin yes"))
        self.assertTrue(self.check("line-in-file:/etc/missing:any"))

    def test_user_in_group_and_uid(self) -> None:
        self.assertEqual(self.check("user-in-group:sshd:sshd"), [])  # primary gid matches
        self.assertEqual(self.check("user-in-group:alice:wheel"), [])  # member list
        self.assertTrue(self.check("user-in-group:alice:sshd"))
        self.assertTrue(self.check("user-in-group:ghost:wheel"))
        self.assertEqual(self.check("uid-eq:sshd:50"), [])
        self.assertTrue(self.check("uid-eq:sshd:51"))
        self.assertTrue(self.check("uid-eq:ghost:0"))

    def test_evaluate_ignores_actions_and_returns_all_failures(self) -> None:
        entries = ["ldconfig", "user-exists:sshd", "user-exists:nope", "uid-eq:sshd:0"]
        self.assertEqual(
            triggers.evaluate(self.paths, entries, "preinstall"),
            ["user-exists:nope", "uid-eq:sshd:0"],
        )


class PackCliTests(Base):
    def test_pack_carries_preinstall_and_postinstall_entries(self) -> None:
        package = self.pack(
            "demo",
            "1.0",
            {"usr/bin/demo": b"d"},
            hooks_preinstall=["user-exists:sshd", "uid-eq:sshd:50"],
            hooks_postinstall=["dir-exists:/run/sshd"],
        )
        doc = manifest_of(package)
        self.assertEqual(doc["hooks"]["preinstall"], ["user-exists:sshd", "uid-eq:sshd:50"])
        self.assertEqual(doc["hooks"]["postinstall"], ["dir-exists:/run/sshd"])
        self.assertEqual(doc["hooks"]["preremove"], [])

    def test_pack_without_preinstall_keeps_old_shape(self) -> None:
        package = self.pack("demo", "1.0", {"usr/bin/demo": b"d"})
        self.assertNotIn("preinstall", manifest_of(package)["hooks"])

    def test_cli_pack_preinstall_flag(self) -> None:
        stage_root = os.path.join(self.base, "stageroot")
        pkgdir = os.path.join(stage_root, "demo-1.0")
        os.makedirs(os.path.join(pkgdir, "usr/bin"))
        with open(os.path.join(pkgdir, "usr/bin/demo"), "wb") as handle:
            handle.write(b"x")
        out = os.path.join(self.base, "out2")
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            rc = cli.main(
                [
                    "--stage", stage_root,
                    "--out", out,
                    "--class", "port",
                    "--preinstall", "user-exists:sshd",
                    "demo-1.0",
                ]
            )
        self.assertEqual(rc, 0)
        produced = buf.getvalue().strip().splitlines()[-1]
        self.assertEqual(manifest_of(produced)["hooks"]["preinstall"], ["user-exists:sshd"])


class PreinstallFlowTests(Base):
    def _package(self) -> str:
        return self.pack(
            "demo",
            "1.0",
            {
                "usr/bin/demo": b"#!/bin/sh\necho demo\n",
                "usr/share/yuer/actions/demo/preinstall.sh": b"#!/bin/sh\necho setup sshd\n",
            },
            hooks_preinstall=["user-exists:demo"],
        )

    def test_preinstall_failure_aborts_before_writing(self) -> None:
        package = self._package()
        with self.assertRaises(PreconditionError) as caught:
            installer.install(self.paths, package)
        exc = caught.exception
        self.assertEqual(exc.checks, ["user-exists:demo"])
        self.assertEqual(exc.script, "usr/share/yuer/actions/demo/preinstall.sh")
        self.assertIn("echo setup sshd", exc.script_text or "")
        self.assertFalse(os.path.exists(os.path.join(self.root, "usr/bin/demo")))
        self.assertFalse(os.path.exists(self.paths.pkgdb))

    def test_preinstall_failure_cli_prompt_then_success(self) -> None:
        package = self._package()
        rc, out, err = self.cli("install", package)
        self.assertEqual(rc, 4)
        self.assertEqual(out, "")
        self.assertIn("action required", err)
        self.assertIn("user-exists:demo", err)
        self.assertIn("echo setup sshd", err)
        self.assertFalse(os.path.exists(os.path.join(self.root, "usr/bin/demo")))

        self.write_root_file("etc/passwd", "demo:x:1000:1000::/home/demo:/bin/sh\n")
        rc, out, err = self.cli("install", package)
        self.assertEqual(rc, 0, err)
        self.assertIn("installed demo 1.0", out)
        self.assertTrue(os.path.isfile(os.path.join(self.root, "usr/bin/demo")))
        self.assertTrue(
            os.path.isfile(
                os.path.join(self.root, "usr/share/yuer/actions/demo/preinstall.sh")
            )
        )

    def test_dry_run_precondition_also_fails(self) -> None:
        package = self._package()
        rc, out, err = self.cli("install", package, "--dry-run")
        self.assertEqual(rc, 4)
        self.assertIn("action required", err)
        self.assertEqual(out, "")

    def test_preinstall_precheck_helper_does_not_write(self) -> None:
        package = self._package()
        with self.assertRaises(PreconditionError):
            installer.preinstall_precheck(self.paths, package)
        self.assertFalse(os.path.exists(os.path.join(self.root, "usr/bin/demo")))
        self.assertFalse(os.path.exists(self.paths.pkgdb))


class PostinstallFlowTests(Base):
    def _package(self) -> str:
        return self.pack(
            "demo",
            "1.0",
            {
                "usr/bin/demo": b"#!/bin/sh\necho demo\n",
                "usr/share/yuer/actions/demo/postinstall.sh": b"#!/bin/sh\necho finish\n",
            },
            hooks_postinstall=["file-exists:/run/demo"],
        )

    def test_postinstall_check_prompt_after_install(self) -> None:
        package = self._package()
        rc, out, err = self.cli("install", package)
        self.assertEqual(rc, 0, err)
        self.assertIn("installed demo 1.0", out)
        self.assertIn("action required", err)
        self.assertIn("postinstall check not satisfied", err)
        self.assertIn("file-exists:/run/demo", err)
        self.assertIn("echo finish", err)
        self.assertTrue(os.path.isfile(os.path.join(self.root, "usr/bin/demo")))

    def test_postinstall_check_json_field(self) -> None:
        package = self._package()
        rc, out, err = self.cli("install", package, "--json")
        self.assertEqual(rc, 0, err)
        payload = json.loads(out)
        self.assertEqual(
            payload["actions_required"],
            [
                {
                    "phase": "postinstall",
                    "checks": ["file-exists:/run/demo"],
                    "script": "usr/share/yuer/actions/demo/postinstall.sh",
                }
            ],
        )

    def test_postinstall_check_passes_when_satisfied(self) -> None:
        package = self._package()
        self.write_root_file("run/demo", "ok\n")
        result = installer.install(self.paths, package)
        self.assertEqual(result.get("actions_required"), [])
        rc, out, err = self.cli("install", package)
        self.assertEqual(rc, 0, err)
        self.assertNotIn("action required", err)

    def test_action_failure_is_warning(self) -> None:
        package = self.pack(
            "demo",
            "1.0",
            {"usr/bin/demo": b"d"},
            hooks_postinstall=["daemon-reload"],
        )
        result = installer.install(self.paths, package)
        self.assertTrue(
            any("hook postinstall: daemon-reload" in item for item in result["warnings"]),
            result["warnings"],
        )
        self.assertIn("txn", result)

    def test_preremove_actions_run_on_remove(self) -> None:
        package = self.pack(
            "demo",
            "1.0",
            {"usr/bin/demo": b"d"},
            hooks_preremove=["daemon-reload"],
        )
        installer.install(self.paths, package)
        result = installer.remove(self.paths, "demo")
        self.assertTrue(
            any("hook preremove: daemon-reload" in item for item in result["warnings"]),
            result["warnings"],
        )


class HookRunTests(Base):
    def test_missing_tool_is_warning(self) -> None:
        doc = {"hooks": {"postinstall": ["icon-cache"]}}
        with mock.patch.object(hookrun, "_which", return_value=None):
            warnings = hookrun.run_actions(self.paths, doc, "postinstall")
        self.assertEqual(len(warnings), 1)
        self.assertIn("hook postinstall: icon-cache", warnings[0])
        self.assertIn("not found", warnings[0])

    def test_command_failure_is_warning(self) -> None:
        fake = mock.Mock(returncode=2, stdout="", stderr="boom")
        # System-wide actions are skipped when --root is not / (never touch the host).
        with mock.patch.object(hookrun, "_which", return_value="/fake/udevadm"):
            with mock.patch("yuer.hookrun.subprocess.run", return_value=fake):
                warnings = hookrun.run_actions(
                    self.paths, {"hooks": {"postinstall": ["udev-reload"]}}, "postinstall"
                )
        self.assertTrue(warnings)
        self.assertIn("root is not /", warnings[0])

        # Root-aware actions run and their failure is a warning (W).
        with mock.patch.object(hookrun, "_which", return_value="/fake/systemd-sysusers"):
            with mock.patch("yuer.hookrun.subprocess.run", return_value=fake) as run:
                warnings = hookrun.run_actions(
                    self.paths, {"hooks": {"postinstall": ["sysusers"]}}, "postinstall"
                )
        self.assertIn("exit 2: boom", warnings[0])
        self.assertEqual(
            run.call_args[0][0],
            ["/fake/systemd-sysusers", f"--root={self.root}"],
        )

    def test_ldconfig_uses_root_flag(self) -> None:
        fake = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(hookrun, "_which", return_value="/sbin/ldconfig"):
            with mock.patch("yuer.hookrun.subprocess.run", return_value=fake) as run:
                warnings = hookrun.run_actions(
                    self.paths, {"hooks": {"postinstall": ["ldconfig"]}}, "postinstall"
                )
        self.assertEqual(warnings, [])
        self.assertEqual(run.call_args[0][0], ["/sbin/ldconfig", "-r", self.root])

    def test_mime_db_uses_root_path(self) -> None:
        os.makedirs(os.path.join(self.root, "usr/share/mime"), exist_ok=True)
        fake = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(
            hookrun, "_which", return_value="/usr/bin/update-mime-database"
        ):
            with mock.patch("yuer.hookrun.subprocess.run", return_value=fake) as run:
                warnings = hookrun.run_actions(
                    self.paths,
                    {"hooks": {"postinstall": ["mime-db"]}},
                    "postinstall",
                )
        self.assertEqual(warnings, [])
        self.assertEqual(
            run.call_args[0][0],
            ["/usr/bin/update-mime-database", os.path.join(self.root, "usr/share/mime")],
        )

    def test_mime_db_missing_dir_is_noop(self) -> None:
        with mock.patch.object(
            hookrun, "_which", return_value="/usr/bin/update-mime-database"
        ):
            with mock.patch("yuer.hookrun.subprocess.run") as run:
                warnings = hookrun.run_actions(
                    self.paths,
                    {"hooks": {"postinstall": ["mime-db"]}},
                    "postinstall",
                )
        self.assertEqual(warnings, [])
        run.assert_not_called()

    def test_pixbuf_loaders_and_immodules(self) -> None:
        # root != / : skipped entirely (never touches the host)
        with mock.patch.object(hookrun, "_which", return_value="/fake/q"):
            warnings = hookrun.run_actions(
                self.paths,
                {"hooks": {"postinstall": ["pixbuf-loaders", "immodules"]}},
                "postinstall",
            )
        self.assertEqual(len(warnings), 2)
        for item in warnings:
            self.assertIn("root is not /", item)
        # root / : runs the cache-update command
        fake = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(hookrun, "_which", return_value="/fake/q"):
            with mock.patch("yuer.hookrun.subprocess.run", return_value=fake) as run:
                warnings = hookrun.run_actions(
                    Paths("/"),
                    {"hooks": {"postinstall": ["pixbuf-loaders", "immodules"]}},
                    "postinstall",
                )
        self.assertEqual(warnings, [])
        self.assertIn(
            ["/fake/q", "--update-cache"],
            [call[0][0] for call in run.call_args_list],
        )

    def test_pixbuf_loaders_creates_cache_dir(self) -> None:
        cache = os.path.join(self.root, "usr/lib/gdk-pixbuf-2.0/2.10.0/loaders.cache")
        pkg = mock.Mock(returncode=0, stdout=cache + "\n", stderr="")
        run = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(
            hookrun, "_which", side_effect=lambda n: f"/fake/{n}"
        ), mock.patch("yuer.hookrun.subprocess.run", side_effect=[pkg, run]) as proc:
            warnings = hookrun.run_actions(
                Paths("/"), {"hooks": {"postinstall": ["pixbuf-loaders"]}}, "postinstall"
            )
        self.assertEqual(warnings, [])
        self.assertTrue(os.path.isdir(os.path.dirname(cache)))
        self.assertEqual(proc.call_args_list[0][0][0][0], "/fake/pkg-config")
        self.assertEqual(proc.call_args_list[1][0][0], ["/fake/gdk-pixbuf-query-loaders", "--update-cache"])

    def test_pixbuf_loaders_missing_tool(self) -> None:
        with mock.patch.object(hookrun, "_which", return_value=None):
            warnings = hookrun.run_actions(
                Paths("/"),
                {"hooks": {"postinstall": ["pixbuf-loaders"]}},
                "postinstall",
            )
        self.assertIn("gdk-pixbuf-query-loaders not found", warnings[0])

    def test_sysusers_missing_tool(self) -> None:
        with mock.patch.object(hookrun, "_which", return_value=None):
            warnings = hookrun.run_actions(
                self.paths, {"hooks": {"postinstall": ["sysusers"]}}, "postinstall"
            )
        self.assertIn("systemd-sysusers not found", warnings[0])




class ScriptPromptTests(Base):
    """t0009: interactive I/Y/N prompt for hook scripts."""

    def _pre_package(self) -> str:
        return self.pack(
            "demo",
            "1.0",
            {
                "usr/bin/demo": b"d",
                "usr/share/yuer/actions/demo/preinstall.sh": b"#!/bin/sh\necho pre\n",
            },
            hooks_preinstall=["user-exists:demo"],
        )

    def _post_package(self) -> str:
        return self.pack(
            "demo",
            "1.0",
            {
                "usr/bin/demo": b"d",
                "usr/share/yuer/actions/demo/postinstall.sh": b"#!/bin/sh\necho post\n",
            },
            hooks_postinstall=["file-exists:/run/demo"],
        )

    def test_preinstall_ignore_continues(self) -> None:
        package = self._pre_package()
        calls = []

        def prompt(phase, pkg, checks, script, text, allow_run):
            calls.append((phase, pkg, checks, script, text, allow_run))
            return "ignore"

        result = installer.install(self.paths, package, script_prompt=prompt)
        self.assertEqual(calls[0][0], "preinstall")
        self.assertEqual(calls[0][2], ["user-exists:demo"])
        self.assertEqual(calls[0][3], "usr/share/yuer/actions/demo/preinstall.sh")
        self.assertIn("echo pre", calls[0][4] or "")
        self.assertFalse(calls[0][5])  # --root is not / -> Y not allowed
        self.assertIn(
            "preinstall script ignored by user",
            " ".join(result["warnings"]),
        )
        self.assertTrue(os.path.isfile(os.path.join(self.root, "usr/bin/demo")))

    def test_preinstall_abort(self) -> None:
        package = self._pre_package()
        with self.assertRaises(PreconditionError) as caught:
            installer.install(self.paths, package, script_prompt=lambda *a: "abort")
        self.assertTrue(caught.exception.prompted)
        self.assertFalse(os.path.exists(os.path.join(self.root, "usr/bin/demo")))

    def test_preinstall_run_success(self) -> None:
        package = self._pre_package()

        def prompt(phase, pkg, checks, script, text, allow_run):
            # Simulate the script creating the user under the target root.
            self.write_root_file("etc/passwd", "demo:x:1000:1000::/home/demo:/bin/sh\n")
            return "run"

        with mock.patch.object(installer, "_run_hook_script", return_value=(True, "")) as run:
            result = installer.install(self.paths, package, script_prompt=prompt)
        self.assertEqual(run.call_count, 1)
        self.assertTrue(result["txn"])
        self.assertTrue(os.path.isfile(os.path.join(self.root, "usr/bin/demo")))

    def test_preinstall_run_failure(self) -> None:
        package = self._pre_package()
        with mock.patch.object(
            installer, "_run_hook_script", return_value=(False, "exit 1: boom")
        ):
            with self.assertRaises(InstallError) as caught:
                installer.install(
                    self.paths, package, script_prompt=lambda *a: "run"
                )
        self.assertIn("preinstall script failed", str(caught.exception))
        self.assertIn("boom", str(caught.exception))
        self.assertFalse(os.path.exists(os.path.join(self.root, "usr/bin/demo")))

    def test_preinstall_run_still_failing_checks(self) -> None:
        package = self._pre_package()
        with mock.patch.object(installer, "_run_hook_script", return_value=(True, "")):
            with self.assertRaises(PreconditionError) as caught:
                installer.install(
                    self.paths, package, script_prompt=lambda *a: "run"
                )
        self.assertIn("did not satisfy checks", str(caught.exception))
        self.assertTrue(caught.exception.prompted)

    def test_preinstall_script_only_without_checks_prompts(self) -> None:
        package = self.pack(
            "demo",
            "1.0",
            {
                "usr/bin/demo": b"d",
                "usr/share/yuer/actions/demo/preinstall.sh": b"#!/bin/sh\ntrue\n",
            },
        )
        calls = []

        def prompt(phase, pkg, checks, script, text, allow_run):
            calls.append((phase, checks, script))
            return "ignore"

        result = installer.install(self.paths, package, script_prompt=prompt)
        self.assertEqual(calls, [("preinstall", [], "usr/share/yuer/actions/demo/preinstall.sh")])
        self.assertIn(
            "preinstall script ignored by user", " ".join(result["warnings"])
        )

    def test_postinstall_prompt_ignore(self) -> None:
        package = self._post_package()
        calls = []

        def prompt(phase, pkg, checks, script, text, allow_run):
            calls.append((phase, checks, script))
            return "ignore"

        result = installer.install(self.paths, package, script_prompt=prompt)
        self.assertEqual(calls[0][0], "postinstall")
        self.assertEqual(calls[0][1], ["file-exists:/run/demo"])
        self.assertEqual(result["actions_required"], [])
        self.assertIn(
            "postinstall script ignored by user", " ".join(result["warnings"])
        )

    def test_postinstall_prompt_run(self) -> None:
        package = self._post_package()
        with mock.patch.object(
            installer, "_run_hook_script", return_value=(True, "")
        ) as run:
            result = installer.install(
                self.paths, package, script_prompt=lambda *a: "run"
            )
        self.assertEqual(run.call_count, 1)
        self.assertEqual(result["actions_required"], [])

    def test_postinstall_prompt_run_failure_is_warning(self) -> None:
        package = self._post_package()
        with mock.patch.object(
            installer, "_run_hook_script", return_value=(False, "exit 3: bad")
        ):
            result = installer.install(
                self.paths, package, script_prompt=lambda *a: "run"
            )
        self.assertIn(
            "postinstall script failed", " ".join(result["warnings"])
        )
        self.assertTrue(result["actions_required"])

    def test_postinstall_script_only_prompts(self) -> None:
        package = self.pack(
            "demo",
            "1.0",
            {
                "usr/bin/demo": b"d",
                "usr/share/yuer/actions/demo/postinstall.sh": b"#!/bin/sh\ntrue\n",
            },
        )
        calls = []

        def prompt(phase, pkg, checks, script, text, allow_run):
            calls.append((phase, checks, script))
            return "ignore"

        installer.install(self.paths, package, script_prompt=prompt)
        self.assertEqual(calls[0][0], "postinstall")
        self.assertEqual(calls[0][1], [])

    def _preremove_package(self) -> str:
        return self.pack(
            "demo",
            "1.0",
            {
                "usr/bin/demo": b"d",
                "usr/share/yuer/actions/demo/preremove.sh": b"#!/bin/sh\necho rm\n",
            },
        )

    def test_remove_preremove_prompt_abort(self) -> None:
        package = self._preremove_package()
        installer.install(self.paths, package)
        with self.assertRaises(UsageError):
            installer.remove(self.paths, "demo", script_prompt=lambda *a: "abort")
        self.assertTrue(os.path.isfile(os.path.join(self.root, "usr/bin/demo")))
        rows = installer.listing(self.paths)
        self.assertEqual([row["name"] for row in rows], ["demo"])

    def test_remove_preremove_prompt_ignore(self) -> None:
        package = self._preremove_package()
        installer.install(self.paths, package)
        result = installer.remove(
            self.paths, "demo", script_prompt=lambda *a: "ignore"
        )
        self.assertIn(
            "preremove script ignored by user", " ".join(result["warnings"])
        )
        self.assertFalse(os.path.isfile(os.path.join(self.root, "usr/bin/demo")))

    def test_remove_preremove_prompt_run(self) -> None:
        package = self._preremove_package()
        installer.install(self.paths, package)
        with mock.patch.object(
            installer, "_run_hook_script", return_value=(True, "")
        ) as run:
            installer.remove(self.paths, "demo", script_prompt=lambda *a: "run")
        self.assertEqual(run.call_count, 1)

    def test_remove_preremove_without_prompt_aborts(self) -> None:
        package = self._preremove_package()
        installer.install(self.paths, package)
        with self.assertRaises(PreconditionError) as caught:
            installer.remove(self.paths, "demo")
        self.assertEqual(caught.exception.phase, "preremove")
        self.assertIn("echo rm", caught.exception.script_text or "")

    def test_cli_interactive_choices(self) -> None:
        class FakeTTY(io.StringIO):
            def isatty(self) -> bool:
                return True

        package = self._pre_package()
        with mock.patch.object(sys, "stdin", FakeTTY()):
            with mock.patch("builtins.input", return_value="N"):
                rc, out, err = self.cli("install", package)
        self.assertEqual(rc, 4)
        self.assertEqual(out, "")
        self.assertIn("Choose:", err)
        self.assertIn("default N", err)
        self.assertFalse(os.path.exists(os.path.join(self.root, "usr/bin/demo")))

        with mock.patch.object(sys, "stdin", FakeTTY()):
            with mock.patch("builtins.input", return_value="I"):
                rc, out, err = self.cli("install", package)
        self.assertEqual(rc, 0, err)
        self.assertIn("installed demo 1.0", out)
        self.assertIn("preinstall script ignored by user", out)
        self.assertTrue(os.path.isfile(os.path.join(self.root, "usr/bin/demo")))

    def test_cli_json_never_prompts(self) -> None:
        class FakeTTY(io.StringIO):
            def isatty(self) -> bool:
                return True

        package = self._pre_package()
        with mock.patch.object(sys, "stdin", FakeTTY()):
            rc, out, err = self.cli("install", package, "--json")
        self.assertEqual(rc, 4)
        self.assertEqual(out, "")
        self.assertIn("action required", err)

    def test_cli_interactive_postinstall_prompt_default_ignore(self) -> None:
        class FakeTTY(io.StringIO):
            def isatty(self) -> bool:
                return True

        package = self._post_package()
        with mock.patch.object(sys, "stdin", FakeTTY()):
            with mock.patch("builtins.input", return_value=""):
                rc, out, err = self.cli("install", package)
        self.assertEqual(rc, 0, err)
        self.assertIn("postinstall script ignored by user", out)
        self.assertIn("default I", err)


class RunScriptTests(unittest.TestCase):
    """Hook script execution streams output live to stderr."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="yuer-run-")
        self.addCleanup(self._tmp.cleanup)

    def _script(self, body: str) -> str:
        path = os.path.join(self._tmp.name, "hook.sh")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\n" + body + "\n")
        return path

    def _run(self, script: str, timeout: float = 10.0):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            ok, message = installer._run_script(script, timeout=timeout)
        return ok, message, err.getvalue()

    def test_streams_output_to_stderr(self) -> None:
        script = self._script("printf 'Checking... '\nsleep 0.05\nprintf 'done\\n'")
        ok, message, err = self._run(script)
        self.assertTrue(ok, message)
        self.assertIn("running " + script, err)
        self.assertIn("Checking... done", err)

    def test_label_is_announced_instead_of_stage_path(self) -> None:
        script = self._script("true")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            ok, _message = installer._run_script(
                script, label="usr/share/yuer/actions/demo/postinstall.sh"
            )
        self.assertTrue(ok)
        self.assertIn("running usr/share/yuer/actions/demo/postinstall.sh ...", err.getvalue())

    def test_failure_reports_exit_and_tail(self) -> None:
        script = self._script("echo out\necho bad >&2\nexit 3")
        ok, message, err = self._run(script)
        self.assertFalse(ok)
        self.assertEqual(message, "exit 3: bad")
        self.assertIn("out", err)
        self.assertIn("bad", err)

    def test_timeout_kills_script(self) -> None:
        script = self._script("echo start\nsleep 5")
        ok, message, err = self._run(script, timeout=0.3)
        self.assertFalse(ok)
        self.assertEqual(message, "timed out after 0.3s")
        self.assertIn("start", err)

    def test_run_hook_script_requires_real_root(self) -> None:
        script = self._script("exit 9")
        paths = Paths(root=self._tmp.name)
        with contextlib.redirect_stderr(io.StringIO()):
            ok, message = installer._run_hook_script(paths, script)
        self.assertFalse(ok)
        self.assertIn("--root is not /", message)

    def test_run_hook_script_delegates_when_root(self) -> None:
        paths = Paths(root="/")
        with mock.patch.object(
            installer, "_run_script", return_value=(True, "")
        ) as run:
            ok, message = installer._run_hook_script(paths, "/tmp/x.sh")
        self.assertTrue(ok)
        self.assertEqual(message, "")
        run.assert_called_once_with("/tmp/x.sh", label=None)


class GreenPromptTests(unittest.TestCase):
    def test_green_only_on_tty(self) -> None:
        class Fake(io.StringIO):
            def __init__(self, tty: bool) -> None:
                super().__init__()
                self._tty = tty

            def isatty(self) -> bool:
                return self._tty

        with mock.patch.object(sys, "stderr", Fake(True)):
            painted = cli._paint_green("hello")
        self.assertIn("\x1b[32m", painted)
        self.assertIn("\x1b[0m", painted)
        with mock.patch.object(sys, "stderr", Fake(False)):
            self.assertEqual(cli._paint_green("hello"), "hello")


if __name__ == "__main__":
    unittest.main()
