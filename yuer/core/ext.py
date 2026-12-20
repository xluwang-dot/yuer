"""The chun package's single extension point ``ext.json`` (optional member):
the reader is lenient and ignores anything unknown.

Spec: ``docs/chun-format-compat.md``. The container and the core of
``manifest.json`` are permanently frozen; future "ignorable semantics"
(distribution provenance, capability hints, build traceability, ...) go here
only:

- Location: tar root, fixed name ``ext.json``; **optional** (absent in old
  packages = empty extension, which is legal);
- Structure (``ext_schema = 1``)::

      {"ext_schema": 1, "namespaces": {"chunos": {...}, "yuer": {...}}}

- Each namespace evolves independently; a reader only takes the namespaces it
  knows and ignores the rest;
- ``ext_schema`` describes only this file: a future version (``> EXT_SCHEMA``)
  is ignored wholesale — the core install never depends on extensions;
- Security constraints: a root-level regular file, UTF-8 JSON object, at most
  1 MiB;
- Never enters ``data/``, the ``files`` manifest or the ledger, and never
  participates in ``files_digest`` / ``manifest_digest``.
"""

from __future__ import annotations

import json
from typing import Any

MEMBER_NAME = "ext.json"
EXT_SCHEMA = 1
MAX_BYTES = 1024 * 1024


class ExtError(ValueError):
    """ext.json is invalid (structure/type/size/encoding)."""


def empty() -> dict[str, Any]:
    """Empty extension (old package without ``ext.json``, or a future version
    ignored wholesale)."""
    return {"ext_schema": EXT_SCHEMA, "namespaces": {}}


def validate(doc: Any) -> list[str]:
    """Structural validation, returns a problem list (no exception).

    ``ext_schema > EXT_SCHEMA`` counts as a "future legal version": only the
    top level being an object and ``ext_schema`` an integer >= 1 are required;
    the rest of the structure belongs to a new reader that understands it (old
    readers ignore the whole file). Unknown top-level fields and unknown
    namespaces are always ignored, never reported.
    """
    if not isinstance(doc, dict):
        return ["ext.json is not a JSON object"]
    version = doc.get("ext_schema")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        return [f"illegal ext_schema: {version!r}"]
    if version > EXT_SCHEMA:
        return []
    problems: list[str] = []
    namespaces = doc.get("namespaces", {})
    if not isinstance(namespaces, dict):
        problems.append("namespaces is not an object")
    else:
        for name, value in namespaces.items():
            if not isinstance(name, str) or not name:
                problems.append(f"illegal namespace name: {name!r}")
            elif not isinstance(value, dict):
                problems.append(f"namespaces.{name} is not an object")
    return problems


def loads(data: bytes, *, where: str = MEMBER_NAME) -> dict[str, Any]:
    """Parse raw ext.json bytes; raises :class:`ExtError` when invalid, returns
    the empty extension for future versions."""
    if not isinstance(data, (bytes, bytearray)):
        raise ExtError(f"{where}: not bytes")
    if len(data) > MAX_BYTES:
        raise ExtError(f"{where}: exceeds the {MAX_BYTES} byte limit")
    try:
        doc = json.loads(bytes(data).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ExtError(f"{where}: not valid UTF-8 JSON ({exc})") from None
    problems = validate(doc)
    if problems:
        raise ExtError(f"{where}: " + "; ".join(problems))
    if doc["ext_schema"] > EXT_SCHEMA:
        return empty()
    if "namespaces" not in doc:
        doc["namespaces"] = {}
    return doc


def namespace(doc: dict[str, Any] | None, name: str) -> dict[str, Any]:
    """Return the object for the given namespace; missing/unknown/wrong type
    all yield an empty dict."""
    if not isinstance(doc, dict):
        return {}
    namespaces = doc.get("namespaces")
    if not isinstance(namespaces, dict):
        return {}
    value = namespaces.get(name)
    return dict(value) if isinstance(value, dict) else {}
