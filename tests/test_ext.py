"""``core.ext`` — parsing and lenient rules of chun's single extension point ext.json."""

from __future__ import annotations

import json
import unittest

from yuer.core import ext


class ExtTests(unittest.TestCase):
    def test_empty_extension(self) -> None:
        self.assertEqual(ext.empty(), {"ext_schema": 1, "namespaces": {}})
        self.assertEqual(ext.namespace(ext.empty(), "chunos"), {})

    def test_parse_valid_namespaces(self) -> None:
        doc = ext.loads(
            json.dumps(
                {
                    "ext_schema": 1,
                    "namespaces": {
                        "chunos": {"class": "core"},
                        "yuer": {},
                    },
                }
            ).encode()
        )
        self.assertEqual(doc["ext_schema"], 1)
        self.assertEqual(ext.namespace(doc, "chunos"), {"class": "core"})
        self.assertEqual(ext.namespace(doc, "unknown"), {})
        self.assertEqual(ext.namespace(doc, "missing"), {})

    def test_namespace_copies(self) -> None:
        doc = ext.loads(
            json.dumps({"ext_schema": 1, "namespaces": {"a": {"k": 1}}}).encode()
        )
        got = ext.namespace(doc, "a")
        got["k"] = 2
        self.assertEqual(ext.namespace(doc, "a"), {"k": 1})

    def test_namespaces_missing_defaults_empty(self) -> None:
        doc = ext.loads(json.dumps({"ext_schema": 1}).encode())
        self.assertEqual(doc["namespaces"], {})

    def test_unknown_top_fields_ignored(self) -> None:
        doc = ext.loads(
            json.dumps({"ext_schema": 1, "future": True}).encode()
        )
        self.assertEqual(ext.namespace(doc, "chunos"), {})

    def test_future_ext_schema_ignored(self) -> None:
        """A future major version is ignored wholesale (old readers never depend on extensions)."""
        doc = ext.loads(
            json.dumps({"ext_schema": 2, "anything": [1, 2, 3]}).encode()
        )
        self.assertEqual(doc, ext.empty())
        self.assertEqual(ext.validate({"ext_schema": 2, "anything": [1]}), [])

    def test_invalid_shapes(self) -> None:
        cases = [
            b"not json",
            b"\xff\xfe",
            json.dumps([]).encode(),
            json.dumps({"ext_schema": "1"}).encode(),
            json.dumps({"ext_schema": True}).encode(),
            json.dumps({"ext_schema": 0}).encode(),
            json.dumps({"namespaces": {}}).encode(),
            json.dumps({"ext_schema": 1, "namespaces": []}).encode(),
            json.dumps({"ext_schema": 1, "namespaces": {"a": 1}}).encode(),
            json.dumps({"ext_schema": 1, "namespaces": {"": {}}}).encode(),
        ]
        for raw in cases:
            with self.subTest(raw=raw[:40]):
                with self.assertRaises(ext.ExtError):
                    ext.loads(raw)

    def test_size_limit(self) -> None:
        raw = b"{" + b" " * (ext.MAX_BYTES + 1) + b"}"
        with self.assertRaises(ext.ExtError) as ctx:
            ext.loads(raw)
        self.assertIn("byte limit", str(ctx.exception))

    def test_bad_namespace_lookup(self) -> None:
        self.assertEqual(ext.namespace(None, "x"), {})
        self.assertEqual(ext.namespace({"namespaces": []}, "x"), {})
        self.assertEqual(ext.namespace({"namespaces": {"x": 1}}, "x"), {})


if __name__ == "__main__":
    unittest.main()
