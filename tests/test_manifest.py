"""``core.manifest`` — package format and policy (D11/D12/loader guard)."""

from __future__ import annotations

import os
import tempfile
import unittest

from yuer.core import manifest as mf
from yuer.core.tree import Member


def _members(spec):
    """spec: list of (path, kind, mode, sha/link)"""
    out = []
    for item in spec:
        path, kind, mode, extra = item
        if kind == "file":
            out.append(Member(path, kind, mode, 1, None, extra, "/tmp/x"))
        elif kind == "symlink":
            out.append(Member(path, kind, mode, 0, extra, None, "/tmp/x"))
        else:
            out.append(Member(path, kind, mode, 0, None, None, "/tmp/x"))
    return out


BASE = [
    ("usr/bin/demo", "file", 0o755, "sha256:" + "a" * 64),
    ("usr/lib", "dir", 0o755, None),
    ("usr/lib/libdemo.so", "symlink", 0o777, "libdemo.so.1"),
]


class BuildTests(unittest.TestCase):
    def test_build_and_validate(self) -> None:
        doc = mf.build(_members(BASE), name="demo", version="1.0", class_="port")
        self.assertEqual(doc["schema"], 2)
        self.assertEqual(doc["arch"], mf.arch_name())
        self.assertEqual(doc["files_count"], 3)
        self.assertEqual(mf.validate(doc), [])
        self.assertEqual(len(mf.files_of(doc)), 2)  # directories excluded

    def test_created_at_honors_source_date_epoch(self) -> None:
        os.environ["SOURCE_DATE_EPOCH"] = "0"
        self.addCleanup(os.environ.pop, "SOURCE_DATE_EPOCH", None)
        doc = mf.build(_members(BASE), name="demo", version="1.0", class_="port")
        self.assertEqual(doc["created_at"], "1970-01-01T00:00:00Z")


class PolicyTests(unittest.TestCase):
    def test_reject_usr_lib64(self) -> None:
        with self.assertRaises(mf.ManifestError) as ctx:
            mf.build(
                _members([("usr/lib64/libx.so", "file", 0o644, "sha256:" + "b" * 64)]),
                name="demo", version="1.0", class_="port",
            )
        self.assertIn("usr/lib64", str(ctx.exception))

    def test_allow_top_level_lib64_loader(self) -> None:
        doc = mf.build(
            _members([
                ("lib64/ld-linux-x86-64.so.2", "symlink", 0o777, "../lib/ld-linux-x86-64.so.2"),
                ("lib/x", "dir", 0o755, None),
            ]),
            name="demo", version="1.0", class_="port",
        )
        self.assertEqual(mf.validate(doc), [])

    def test_allow_opt_top_level(self) -> None:
        doc = mf.build(
            _members([
                ("opt/rustc-1.90/bin/rustc", "file", 0o755, "sha256:" + "a" * 64),
                ("usr/bin/rustc", "symlink", 0o777, "../../opt/rustc-1.90/bin/rustc"),
            ]),
            name="demo", version="1.0", class_="port",
        )
        self.assertEqual(mf.validate(doc), [])

    def test_reject_top_level_outside_whitelist(self) -> None:
        with self.assertRaises(mf.ManifestError) as ctx:
            mf.build(
                _members([("srv/demo", "file", 0o644, "sha256:" + "a" * 64)]),
                name="demo", version="1.0", class_="port",
            )
        self.assertIn("top-level", str(ctx.exception))

    def test_reject_identity_files(self) -> None:
        for path in ("etc/passwd", "etc/shadow", "etc/group", "etc/gshadow"):
            with self.assertRaises(mf.ManifestError):
                mf.build(
                    _members([(path, "file", 0o644, "sha256:" + "c" * 64)]),
                    name="demo", version="1.0", class_="port",
                )

    def test_reject_loader_files_but_allow_dir(self) -> None:
        for path in ("etc/ld.so.conf", "etc/ld.so.cache", "etc/ld.so.conf.d/x.conf"):
            with self.assertRaises(mf.ManifestError):
                mf.build(
                    _members([(path, "file", 0o644, "sha256:" + "d" * 64)]),
                    name="demo", version="1.0", class_="port",
                )
        doc = mf.build(
            _members([("etc/ld.so.conf.d", "dir", 0o755, None)]),
            name="demo", version="1.0", class_="port",
        )
        self.assertEqual(mf.validate(doc), [])


class ValidateTests(unittest.TestCase):
    def _doc(self):
        return mf.build(_members(BASE), name="demo", version="1.0", class_="port")

    def test_unknown_top_key(self) -> None:
        doc = self._doc()
        doc["surprise"] = 1
        self.assertTrue(any("unknown fields" in p for p in mf.validate(doc)))

    def test_bad_count(self) -> None:
        doc = self._doc()
        doc["files_count"] = 99
        self.assertTrue(any("files_count" in p for p in mf.validate(doc)))

    def test_digest_tamper(self) -> None:
        doc = self._doc()
        doc["files"][0]["sha256"] = "sha256:" + "e" * 64
        self.assertTrue(any("files_digest" in p for p in mf.validate(doc)))

    def test_symlink_escape(self) -> None:
        doc = self._doc()
        doc["files"][-1]["link"] = "../../../etc/passwd"
        self.assertTrue(any("escapes the tree" in p for p in mf.validate(doc)))

    def test_absolute_name(self) -> None:
        doc = self._doc()
        doc["name"] = "/evil"
        self.assertTrue(any("illegal package name" in p for p in mf.validate(doc)))

    def test_roundtrip(self) -> None:
        doc = self._doc()
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "manifest.json")
            mf.write(path, doc)
            self.assertEqual(mf.read(path), doc)


class Schema2Tests(unittest.TestCase):
    def _build(self, **kwargs):
        kwargs.setdefault("class_", "port")
        return mf.build(_members(BASE), name="demo", version="1.0", **kwargs)

    def test_schema_is_2_and_old_schema_rejected(self) -> None:
        doc = self._build()
        self.assertEqual(doc["schema"], 2)
        doc["schema"] = 1
        problems = mf.validate(doc)
        self.assertTrue(any("schema" in p for p in problems))

    def test_class_required(self) -> None:
        with self.assertRaises(mf.ManifestError) as ctx:
            mf.build(_members(BASE), name="demo", version="1.0")
        self.assertIn("class", str(ctx.exception))

    def test_class_value_validated(self) -> None:
        with self.assertRaises(mf.ManifestError):
            self._build(class_="weird")
        doc = self._build()
        doc["class"] = "weird"
        self.assertTrue(any("class" in p for p in mf.validate(doc)))

    def test_unknown_hook_action(self) -> None:
        with self.assertRaises(mf.ManifestError) as ctx:
            self._build(hooks_postinstall=["rm -rf /"])
        self.assertIn("unknown action", str(ctx.exception))
        self.assertIn("unknown action", "; ".join(
            mf.validate({**self._build(), "hooks": {"postinstall": ["evil"],
                                                     "preremove": []}})
        ))

    def test_hook_phase_mismatch(self) -> None:
        with self.assertRaises(mf.ManifestError) as ctx:
            self._build(hooks_preremove=["install-info"])
        self.assertIn("not allowed", str(ctx.exception))

    def test_depends_shape(self) -> None:
        doc = self._build()
        self.assertEqual(doc["depends"], {"required": [], "optional": []})
        doc["depends"] = {"required": []}
        self.assertTrue(any("optional" in p for p in mf.validate(doc)))
        doc["depends"] = {"required": [], "optional": [], "extra": []}
        self.assertTrue(any("depends" in p for p in mf.validate(doc)))

    def test_depends_self_reference(self) -> None:
        with self.assertRaises(mf.ManifestError) as ctx:
            self._build(depends_required=["demo>=1.0"])
        self.assertIn("self-reference", str(ctx.exception))

    def test_timestamps_utc(self) -> None:
        doc = self._build()
        self.assertRegex(doc["created_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        self.assertRegex(doc["packaged_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
        doc["packaged_at"] = "2026-12-17 10:00:00"
        self.assertTrue(any("packaged_at" in p for p in mf.validate(doc)))

    def test_unknown_fields_still_rejected(self) -> None:
        doc = self._build()
        doc["mystery"] = 1
        self.assertTrue(any("unknown fields" in p for p in mf.validate(doc)))

    def test_reserved_relation_fields(self) -> None:
        doc = self._build(provides=["demo-abi"], conflicts=["old-demo"],
                          replaces=["old-demo"])
        self.assertEqual(doc["provides"], ["demo-abi"])
        self.assertEqual(doc["conflicts"], ["old-demo"])
        self.assertEqual(doc["replaces"], ["old-demo"])
        self.assertEqual(mf.validate(doc), [])

    def test_source_block(self) -> None:
        doc = self._build(source={"url": "https://example.invalid/x.tar.xz",
                                  "sha256": "sha256:" + "a" * 64})
        self.assertEqual(mf.validate(doc), [])
        doc["source"] = {"url": "https://x", "sha256": "not-a-digest"}
        self.assertTrue(any("source" in p for p in mf.validate(doc)))

    def test_preinstall_phase_is_optional(self) -> None:
        doc = self._build()
        self.assertEqual(set(doc["hooks"]), {"postinstall", "preremove"})
        doc["hooks"]["preinstall"] = []
        self.assertEqual(mf.validate(doc), [])

    def test_preinstall_built_only_when_given(self) -> None:
        doc = self._build(hooks_preinstall=[])
        self.assertEqual(doc["hooks"]["preinstall"], [])
        self.assertEqual(mf.validate(doc), [])

    def test_preinstall_rejects_actions(self) -> None:
        with self.assertRaises(mf.ManifestError) as ctx:
            self._build(hooks_preinstall=["ldconfig"])
        self.assertIn("preinstall", str(ctx.exception))
        doc = self._build()
        doc["hooks"]["preinstall"] = ["ldconfig"]
        problems = mf.validate(doc)
        self.assertTrue(any("preinstall" in p for p in problems))

    def test_hooks_missing_required_phase(self) -> None:
        doc = self._build()
        del doc["hooks"]["postinstall"]
        problems = mf.validate(doc)
        self.assertTrue(any("postinstall" in p for p in problems))

    def test_preinstall_must_be_list(self) -> None:
        doc = self._build()
        doc["hooks"]["preinstall"] = "ldconfig"
        problems = mf.validate(doc)
        self.assertTrue(any("preinstall" in p for p in problems))


if __name__ == "__main__":
    unittest.main()
