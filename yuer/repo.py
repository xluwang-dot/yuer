"""Repository client: index cache, dependency closure, planning and downloads.

The repository only serves ``index.json`` (``repo_schema: 1``) and package
files; every package fact stays in the package manifest. This module keeps all
repository-side decisions (version choice, dependency closure, download and
integrity check) in yuer; installing is still done by :mod:`yuer.install`.

Cache layout (under the target root)::

    <root>/var/lib/yuer/server/index.json        # raw bytes fetched by update
    <root>/var/lib/yuer/server/index.meta.json   # url / fetched_at / etag / sha256
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import platform
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from . import config
from .core import version as versionlib
from .core.errors import InstallError, RepoError
from .core.jsonio import atomic_write_bytes
from .core.paths import Paths
from .core.progress import Progress
from .core.store import PkgDB

REPO_SCHEMA = 1
META_SCHEMA = 1
DEFAULT_TIMEOUT = 30
RETRIES = 2
RETRY_DELAYS = (1, 2)
MIB = 1 << 20
SEARCH_LIMIT = 100
_SHA_PREFIX = "sha256:"
_HEX = frozenset("0123456789abcdef")


def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------
def repo_url(paths: Paths) -> str | None:
    """The configured repository URL (``config.json`` field ``repo``)."""
    doc = config.load(paths)
    value = doc.get("repo")
    if not isinstance(value, str):
        return None
    value = value.strip().rstrip("/")
    return value or None


def require_repo(paths: Paths) -> str:
    url = repo_url(paths)
    if not url:
        raise RepoError(
            'no repository configured: add "repo": "<url>" to '
            f"{config.config_path(paths)}"
        )
    return url


# --------------------------------------------------------------------------
# URL / path helpers
# --------------------------------------------------------------------------
def _source(url: str) -> tuple[str, str]:
    """Classify the repository URL: ``('http', url)`` or ``('file', path)``."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme in ("http", "https"):
        return "http", url.rstrip("/")
    if parsed.scheme == "file":
        return "file", urllib.parse.unquote(parsed.path)
    if parsed.scheme == "":
        return "file", os.path.abspath(os.path.expanduser(url))
    raise RepoError(f"unsupported repository URL: {url}")


def _safe_rel(rel: Any) -> str:
    """Validate a relative package path from the index (no traversal)."""
    if (
        not isinstance(rel, str)
        or not rel
        or rel.startswith("/")
        or "\\" in rel
        or "\x00" in rel
    ):
        raise RepoError(f"invalid file path in index: {rel!r}")
    parts = rel.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise RepoError(f"invalid file path in index: {rel!r}")
    return rel


def _sha_hex(value: Any, where: str) -> str:
    """Return the bare 64-char hex digest of a ``sha256:<hex>`` field."""
    if not isinstance(value, str):
        raise RepoError(f"invalid {where}: not a string")
    text = value[len(_SHA_PREFIX):] if value.startswith(_SHA_PREFIX) else value
    text = text.lower()
    if len(text) != 64 or any(char not in _HEX for char in text):
        raise RepoError(f"invalid {where}: {value!r}")
    return text


def _file_sha256_hex(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


# --------------------------------------------------------------------------
# Index cache (fetch / validate / load)
# --------------------------------------------------------------------------
def _read_meta(paths: Paths) -> dict[str, Any] | None:
    try:
        with open(paths.server_meta, encoding="utf-8") as handle:
            doc = json.load(handle)
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) else None


def _write_meta(paths: Paths, meta: dict[str, Any]) -> None:
    data = json.dumps(meta, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    atomic_write_bytes(paths.server_meta, data.encode("utf-8"), mode=0o644)


def _check_list(value: Any, where: str) -> None:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise RepoError(f"invalid index: {where} must be a list of strings")


def _validate_entry(name: str, entry: Any) -> None:
    where = f"packages.{name}"
    if not isinstance(entry, dict):
        raise RepoError(f"invalid index: {where} entry is not an object")
    if entry.get("name") != name:
        raise RepoError(f"invalid index: {where} entry name mismatch")
    for field in ("version", "arch"):
        if not isinstance(entry.get(field), str) or not entry.get(field):
            raise RepoError(f"invalid index: {where}.{field} must be a non-empty string")
    release = entry.get("release")
    if not isinstance(release, int) or isinstance(release, bool) or release < 1:
        raise RepoError(f"invalid index: {where}.release must be an integer >= 1")
    if "class" in entry and not isinstance(entry.get("class"), str):
        raise RepoError(f"invalid index: {where}.class must be a string")
    _safe_rel(entry.get("file"))
    _sha_hex(entry.get("sha256"), f"{where}.sha256")
    size = entry.get("size")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise RepoError(f"invalid index: {where}.size must be a non-negative integer")
    depends = entry.get("depends")
    if not isinstance(depends, dict):
        raise RepoError(f"invalid index: {where}.depends must be an object")
    for key in ("required", "optional"):
        if key in depends:
            _check_list(depends[key], f"{where}.depends.{key}")
    for field in ("provides", "conflicts", "replaces"):
        if field in entry:
            _check_list(entry[field], f"{where}.{field}")


def validate_index(doc: Any) -> None:
    """Validate the parts of ``index.json`` that yuer relies on."""
    if not isinstance(doc, dict):
        raise RepoError("invalid index: not a JSON object")
    if doc.get("repo_schema") != REPO_SCHEMA:
        raise RepoError(
            f"unsupported repo_schema: {doc.get('repo_schema')!r} "
            f"(expected {REPO_SCHEMA})"
        )
    packages = doc.get("packages")
    if not isinstance(packages, dict):
        raise RepoError("invalid index: packages is not an object")
    seen: dict[str, str] = {}
    for name, entries in packages.items():
        if not isinstance(name, str) or not name:
            raise RepoError("invalid index: package name must be a non-empty string")
        lowered = name.lower()
        other = seen.get(lowered)
        if other is not None and other != name:
            raise RepoError(
                f"invalid index: case-insensitive duplicate package name: {other} / {name}"
            )
        seen[lowered] = name
        if not isinstance(entries, list):
            raise RepoError(f"invalid index: packages.{name} is not a list")
        for entry in entries:
            _validate_entry(name, entry)


def _retry_delay(attempt: int) -> None:
    if attempt < RETRIES:
        time.sleep(RETRY_DELAYS[min(attempt, len(RETRY_DELAYS) - 1)])


def fetch_index(paths: Paths, *, timeout: float = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """Fetch ``<repo>/index.json`` into the local cache (conditional request).

    The cache is only replaced after the downloaded document validates; any
    failure keeps the old cache untouched.
    """
    url = require_repo(paths)
    kind, base = _source(url)
    old_meta = _read_meta(paths)
    usable_meta = (
        old_meta
        if old_meta is not None and str(old_meta.get("url", "")).rstrip("/") == url
        else None
    )

    if kind == "file":
        target = os.path.join(base, "index.json")
        try:
            with open(target, "rb") as handle:
                raw = handle.read()
        except OSError as exc:
            raise RepoError(f"cannot read repository index {target}: {exc}") from None
        return _store_index(paths, url, raw, etag=None, last_modified=None)

    target = url + "/index.json"
    headers: dict[str, str] = {}
    if usable_meta:
        if usable_meta.get("etag"):
            headers["If-None-Match"] = str(usable_meta["etag"])
        if usable_meta.get("last_modified"):
            headers["If-Modified-Since"] = str(usable_meta["last_modified"])

    last_error = "unknown error"
    for attempt in range(RETRIES + 1):
        try:
            request = urllib.request.Request(target, headers=headers)
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read()
                etag = response.headers.get("ETag")
                last_modified = response.headers.get("Last-Modified")
            return _store_index(
                paths, url, raw, etag=etag, last_modified=last_modified
            )
        except urllib.error.HTTPError as exc:
            if exc.code == 304 and usable_meta is not None:
                meta = dict(usable_meta)
                meta["fetched_at"] = now_utc()
                _write_meta(paths, meta)
                try:
                    with open(paths.server_index, encoding="utf-8") as handle:
                        doc = json.load(handle)
                except (OSError, ValueError):
                    raise RepoError(
                        'cached index is unreadable: run "yuer update" first'
                    ) from None
                return {
                    "repo": url,
                    "updated": False,
                    "packages": len(doc.get("packages") or {}),
                    "generated_at": doc.get("generated_at"),
                }
            last_error = f"HTTP {exc.code}"
            if 400 <= exc.code < 500 and exc.code not in (408, 429):
                break
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = str(getattr(exc, "reason", exc))
        _retry_delay(attempt)
    raise RepoError(f"cannot fetch {target}: {last_error}")


def _store_index(
    paths: Paths,
    url: str,
    raw: bytes,
    *,
    etag: str | None,
    last_modified: str | None,
) -> dict[str, Any]:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise RepoError(f"invalid repository index: {exc}") from None
    validate_index(doc)
    atomic_write_bytes(paths.server_index, raw, mode=0o644)
    meta = {
        "schema": META_SCHEMA,
        "url": url,
        "fetched_at": now_utc(),
        "etag": etag,
        "last_modified": last_modified,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "packages": len(doc["packages"]),
        "generated_at": doc.get("generated_at"),
    }
    _write_meta(paths, meta)
    return {
        "repo": url,
        "updated": True,
        "packages": meta["packages"],
        "generated_at": meta["generated_at"],
    }


def load_cached_index(paths: Paths) -> dict[str, Any]:
    """Load the cached index after the four local checks.

    1. ``index.json`` exists;
    2. ``index.meta.json`` exists and records the same repository URL;
    3. its ``sha256`` matches the current ``index.json`` bytes;
    4. the document parses and ``repo_schema == 1`` (with valid entries).
    """
    url = require_repo(paths)
    hint = 'run "yuer update" first'
    if not os.path.isfile(paths.server_index) or not os.path.isfile(paths.server_meta):
        raise RepoError(f"no cached repository index ({hint})")
    meta = _read_meta(paths)
    if meta is None:
        raise RepoError(f"invalid index cache metadata ({hint})")
    if str(meta.get("url", "")).rstrip("/") != url:
        raise RepoError(
            f"cached index is for a different repository ({meta.get('url')!r} != {url!r}): {hint}"
        )
    try:
        with open(paths.server_index, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        raise RepoError(f"cannot read cached index: {exc} ({hint})") from None
    if meta.get("sha256") != hashlib.sha256(raw).hexdigest():
        raise RepoError(f"cached index checksum mismatch ({hint})")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise RepoError(f"invalid cached index: {exc} ({hint})") from None
    validate_index(doc)
    return doc


# --------------------------------------------------------------------------
# Planning (version choice, dependency closure, topology)
# --------------------------------------------------------------------------
def _ledger(paths: Paths) -> dict[str, Any]:
    store = PkgDB(paths)
    if not store.exists():
        return {}
    return store.load().get("packages") or {}


def _installed(paths: Paths) -> dict[str, tuple[str, dict[str, Any]]]:
    out: dict[str, tuple[str, dict[str, Any]]] = {}
    for name, entry in _ledger(paths).items():
        if isinstance(entry, dict):
            out[str(name).lower()] = (str(name), entry)
    return out


def _newer(candidate: dict[str, Any], current: dict[str, Any]) -> bool:
    """Whether ``candidate`` (entry or ledger row) is newer than ``current``."""
    cmp = versionlib.compare(str(candidate.get("version", "")), str(current.get("version", "")))
    if cmp:
        return cmp > 0
    return int(candidate.get("release", 1)) > int(current.get("release", 1))


def _same_version(candidate: dict[str, Any], current: dict[str, Any]) -> bool:
    return (
        versionlib.compare(str(candidate.get("version", "")), str(current.get("version", ""))) == 0
        and int(candidate.get("release", 1)) == int(current.get("release", 1))
    )


def _pick_latest(entries: list[dict[str, Any]]) -> dict[str, Any] | None:
    best: dict[str, Any] | None = None
    for entry in entries:
        if best is None or _newer(entry, best):
            best = entry
    return best


def _satisfies_all(version: str, constraints: list[tuple[str, str, str, str]]) -> bool:
    return all(
        versionlib.satisfies(version, op, want)
        for op, want, _text, _source in constraints
    )


def _describe_constraints(constraints: list[tuple[str, str, str, str]]) -> str:
    if not constraints:
        return "(any version)"
    return ", ".join(sorted({text for _op, _want, text, _source in constraints}))


def build_plan(paths: Paths, *, names: list[str] | None = None) -> dict[str, Any]:
    """Compute the install/upgrade plan from the cached index.

    ``names=None`` upgrades every installed package; otherwise the named
    packages are installed or upgraded (dependencies are closed over locally).
    Returns ``{"repo", "plan", "skipped", "warnings"}`` where ``plan`` is
    already in install order (dependencies first) and each row carries the
    index entry to download.
    """
    index = load_cached_index(paths)
    url = require_repo(paths)
    packages: dict[str, list[dict[str, Any]]] = index.get("packages") or {}
    by_lower: dict[str, tuple[str, list[dict[str, Any]]]] = {
        name.lower(): (name, entries) for name, entries in packages.items()
    }
    installed = _installed(paths)
    host_arch = platform.machine()

    upgrade_all = names is None
    if upgrade_all:
        root_names = [name for name, _entry in installed.values()]
    else:
        seen: set[str] = set()
        root_names = []
        for raw in names:
            lowered = raw.lower()
            if lowered not in seen:
                seen.add(lowered)
                root_names.append(raw)

    warnings: list[str] = []
    skipped: list[dict[str, str]] = []

    def warn(message: str) -> None:
        if message not in warnings:
            warnings.append(message)

    def lookup(name: str) -> tuple[str, list[dict[str, Any]]] | None:
        hit = by_lower.get(name.lower())
        if hit is None:
            return None
        canonical, entries = hit
        if canonical != name:
            warn(f"package name case differs: {name} -> {canonical}")
        return canonical, entries

    root_lowers: set[str] = set()
    for raw in root_names:
        hit = lookup(raw)
        if hit is None:
            if upgrade_all:
                skipped.append({"name": raw, "reason": "not in repository"})
                continue
            raise RepoError(f"unknown package: {raw}")
        root_lowers.add(hit[0].lower())

    # Constraint bookkeeping: req_map[dep][source] = [(op, want, text), ...].
    req_map: dict[str, dict[str, list[tuple[str, str, str]]]] = {}
    contributions: dict[str, dict[str, list[tuple[str, str, str]]]] = {}
    decisions: dict[str, dict[str, Any]] = {}

    queue: list[str] = []
    in_queue: set[str] = set()

    def enqueue(lower: str) -> None:
        if lower not in in_queue:
            in_queue.add(lower)
            queue.append(lower)

    for lower in sorted(root_lowers):
        req_map.setdefault(lower, {})
        enqueue(lower)

    def flat_constraints(lower: str) -> list[tuple[str, str, str, str]]:
        out: list[tuple[str, str, str, str]] = []
        for source, specs in (req_map.get(lower) or {}).items():
            for op, want, text in specs:
                out.append((op, want, text, source))
        return out

    def resolve(lower: str, constraints: list[tuple[str, str, str, str]]) -> dict[str, Any]:
        canonical, entries = by_lower[lower]
        inst_pair = installed.get(lower)
        inst = inst_pair[1] if inst_pair else None
        arch = (inst or {}).get("arch") or host_arch
        candidates = [
            entry
            for entry in entries
            if entry.get("arch") == arch
            and _satisfies_all(str(entry.get("version", "")), constraints)
        ]
        installed_ok = inst is not None and _satisfies_all(
            str(inst.get("version", "")), constraints
        )
        is_root = lower in root_lowers

        if is_root:
            latest = _pick_latest(candidates)
            if latest is None:
                if installed_ok:
                    skipped.append({"name": canonical, "reason": "already up to date"})
                    return {"kind": "keep", "entry": None}
                raise RepoError(
                    f"no version of {canonical} (arch {arch}) satisfies: "
                    f"{_describe_constraints(constraints)}"
                )
            if inst is not None and not _newer(latest, inst):
                reason = (
                    "local version newer than repository"
                    if not _same_version(latest, inst)
                    else "already up to date"
                )
                skipped.append({"name": canonical, "reason": reason})
                return {"kind": "keep", "entry": None}
            return {"kind": "entry", "entry": latest}

        if installed_ok:
            return {"kind": "keep", "entry": None}
        latest = _pick_latest(candidates)
        if latest is None:
            raise InstallError(
                f"cannot satisfy dependency {canonical}: needs "
                f"{_describe_constraints(constraints)} (arch {arch}); "
                "no candidate in repository"
            )
        if inst is not None and not _newer(latest, inst):
            raise InstallError(
                f"cannot satisfy dependency {canonical}: needs "
                f"{_describe_constraints(constraints)}, but repository only has "
                f"{latest.get('version')} (installed {inst.get('version')}; no downgrade)"
            )
        return {"kind": "entry", "entry": latest}

    def apply_dependencies(lower: str, entry: dict[str, Any]) -> None:
        new: dict[str, list[tuple[str, str, str]]] = {}
        depends = entry.get("depends") if isinstance(entry.get("depends"), dict) else {}
        for spec in depends.get("required") or []:
            if not isinstance(spec, str):
                continue
            dep_name, op, want = versionlib.parse(spec)
            if not dep_name:
                continue
            hit = lookup(dep_name)
            dep_lower = dep_name.lower()
            if hit is None:
                inst = installed.get(dep_lower)
                if inst is not None and versionlib.satisfies(
                    str(inst[1].get("version", "")), op, want
                ):
                    continue
                raise InstallError(
                    f"{entry.get('name')} requires {spec}, but the repository has no such package"
                )
            canonical_dep = hit[0]
            dep_lower = canonical_dep.lower()
            new.setdefault(dep_lower, []).append((op, want, spec))
        previous = contributions.get(lower, {})
        if new == previous:
            return
        for dep_lower in set(previous) | set(new):
            target = req_map.setdefault(dep_lower, {})
            if dep_lower in new:
                target[lower] = new[dep_lower]
            else:
                target.pop(lower, None)
            enqueue(dep_lower)
        contributions[lower] = new

    def clear_dependencies(lower: str) -> None:
        previous = contributions.pop(lower, None)
        if not previous:
            return
        for dep_lower in previous:
            target = req_map.get(dep_lower)
            if target and lower in target:
                target.pop(lower, None)
                enqueue(dep_lower)

    steps = 0
    while queue:
        steps += 1
        if steps > 10000:
            raise RepoError("dependency resolution did not converge (dependency cycle?)")
        lower = queue.pop(0)
        in_queue.discard(lower)
        decision = resolve(lower, flat_constraints(lower))
        decisions[lower] = decision
        if decision["kind"] == "entry":
            apply_dependencies(lower, decision["entry"])
        else:
            clear_dependencies(lower)

    # Topological order of the packages that will actually be installed.
    planned: dict[str, dict[str, Any]] = {
        lower: decision["entry"]
        for lower, decision in decisions.items()
        if decision["kind"] == "entry"
    }
    deps_of: dict[str, set[str]] = {}
    for lower, entry in planned.items():
        deps: set[str] = set()
        depends = entry.get("depends") if isinstance(entry.get("depends"), dict) else {}
        for spec in depends.get("required") or []:
            if not isinstance(spec, str):
                continue
            dep_name, _op, _want = versionlib.parse(spec)
            dep_lower = dep_name.lower()
            hit = by_lower.get(dep_lower)
            dep_lower = hit[0].lower() if hit else dep_lower
            if dep_lower != lower and dep_lower in planned:
                deps.add(dep_lower)
        deps_of[lower] = deps

    indegree = {node: len(deps_of[node]) for node in planned}
    dependents: dict[str, list[str]] = {node: [] for node in planned}
    for node, deps in deps_of.items():
        for dep in deps:
            dependents.setdefault(dep, []).append(node)
    ready = sorted(node for node, degree in indegree.items() if degree == 0)
    order: list[str] = []
    while ready:
        node = ready.pop(0)
        order.append(node)
        for parent in sorted(dependents.get(node, [])):
            indegree[parent] -= 1
            if indegree[parent] == 0:
                ready.append(parent)
                ready.sort()
    if len(order) != len(planned):
        cycle = ", ".join(sorted(set(planned) - set(order)))
        raise RepoError(f"dependency cycle among: {cycle}")

    plan_rows: list[dict[str, Any]] = []
    for lower in order:
        entry = planned[lower]
        inst_pair = installed.get(lower)
        plan_rows.append(
            {
                "name": entry["name"],
                "from": inst_pair[1].get("version") if inst_pair else None,
                "to": entry["version"],
                "release": entry["release"],
                "arch": entry["arch"],
                "file": entry["file"],
                "size": entry["size"],
                "sha256": entry["sha256"],
                "entry": entry,
            }
        )
    unique_skipped: list[dict[str, str]] = []
    seen_skipped: set[tuple[str, str]] = set()
    for item in skipped:
        marker = (str(item.get("name")), str(item.get("reason")))
        if marker not in seen_skipped:
            seen_skipped.add(marker)
            unique_skipped.append(item)
    return {
        "repo": url,
        "plan": plan_rows,
        "skipped": unique_skipped,
        "warnings": warnings,
    }


def public_row(row: dict[str, Any]) -> dict[str, Any]:
    """Strip the internal ``entry`` from a plan row (JSON output)."""
    return {key: value for key, value in row.items() if key != "entry"}


# --------------------------------------------------------------------------
# Downloads
# --------------------------------------------------------------------------
def _copy_stream(source, target, *, limit: int | None, progress: Progress | None) -> int:
    written = 0
    acc = 0
    while True:
        if limit is not None and written >= limit:
            break
        block = source.read(min(1 << 16, limit - written) if limit is not None else 1 << 16)
        if not block:
            break
        target.write(block)
        written += len(block)
        if progress is not None:
            acc += len(block)
            while acc >= MIB:
                acc -= MIB
                progress.tick()
    return written


def _usable_download(path: str, row: dict[str, Any]) -> bool:
    try:
        if os.path.getsize(path) != int(row["size"]):
            return False
    except OSError:
        return False
    return _file_sha256_hex(path) == _sha_hex(row["sha256"], "sha256")


def _download_one(
    kind: str,
    base: str,
    row: dict[str, Any],
    target: str,
    *,
    progress: bool,
    timeout: float,
) -> None:
    rel = _safe_rel(row["file"])
    size = int(row["size"])
    part = target + ".part"
    units = max(1, (size + MIB - 1) // MIB)
    prog = Progress(units, f"download {row['name']}", enabled=progress, step=8)
    last_error = "unknown error"
    try:
        for attempt in range(RETRIES + 1):
            try:
                start = os.path.getsize(part) if os.path.isfile(part) else 0
                if start > size:
                    start = 0
                    os.unlink(part)
                if kind == "file":
                    src = os.path.join(base, rel)
                    with open(src, "rb") as source:
                        if start:
                            source.seek(start)
                        mode = "ab" if start else "wb"
                        with open(part, mode) as sink:
                            _copy_stream(
                                source, sink, limit=size - start, progress=prog
                            )
                else:
                    url = base.rstrip("/") + "/" + urllib.parse.quote(rel, safe="/+")
                    headers = {"Range": f"bytes={start}-"} if start else {}
                    request = urllib.request.Request(url, headers=headers)
                    with urllib.request.urlopen(request, timeout=timeout) as response:
                        status = getattr(response, "status", 200)
                        mode = "ab" if start and status == 206 else "wb"
                        resumed = start if mode == "ab" else 0
                        with open(part, mode) as sink:
                            _copy_stream(
                                response,
                                sink,
                                limit=(size - resumed) if size else None,
                                progress=prog,
                            )
                if _usable_download(part, row):
                    os.replace(part, target)
                    if prog.enabled:
                        while prog.n < prog.total:
                            prog.tick()
                    return
                last_error = "checksum or size mismatch"
                try:
                    os.unlink(part)
                except FileNotFoundError:
                    pass
            except urllib.error.HTTPError as exc:
                last_error = f"HTTP {exc.code}"
                if 400 <= exc.code < 500 and exc.code not in (408, 429):
                    break
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_error = str(getattr(exc, "reason", exc))
            _retry_delay(attempt)
        version = row.get("to") or row.get("version") or "?"
        raise RepoError(f"download failed: {row['name']} {version} ({last_error})")
    finally:
        prog.close()


def download_plan(
    plan_rows: list[dict[str, Any]],
    repo: str,
    dest_dir: str,
    *,
    progress: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
) -> list[str]:
    """Download and verify every package of a plan into ``dest_dir``.

    All files are verified before the caller starts installing; any failure
    raises :class:`RepoError` and nothing has been installed.
    """
    kind, base = _source(repo)
    paths: list[str] = []
    for row in plan_rows:
        target = os.path.join(dest_dir, os.path.basename(_safe_rel(row["file"])))
        _download_one(kind, base, row, target, progress=progress, timeout=timeout)
        paths.append(target)
    return paths


# --------------------------------------------------------------------------
# Search (local ledger + repository search API)
# --------------------------------------------------------------------------
def search_local(paths: Paths, pattern: str) -> list[dict[str, Any]]:
    """Filename search in the installed ledger (case-insensitive substring)."""
    needle = pattern.lower()
    ledger = _ledger(paths)
    matches: list[dict[str, Any]] = []
    for name in sorted(ledger):
        entry = ledger[name]
        if not isinstance(entry, dict):
            continue
        hit = sorted(
            str(row.get("path"))
            for row in entry.get("files") or []
            if isinstance(row, dict)
            and isinstance(row.get("path"), str)
            and needle in str(row["path"]).lower()
        )
        if hit:
            matches.append(
                {
                    "name": name,
                    "version": entry.get("version"),
                    "paths": hit,
                }
            )
    return matches


def search_remote(
    paths: Paths, pattern: str, *, timeout: float = DEFAULT_TIMEOUT
) -> dict[str, Any]:
    """Query the repository search API (``GET /api/v1/search``)."""
    url = require_repo(paths)
    kind, base = _source(url)
    if kind == "file":
        raise RepoError("repository search API is not available for a local (file) repository")
    target = (
        base.rstrip("/")
        + "/api/v1/search?path="
        + urllib.parse.quote(pattern, safe="")
        + f"&limit={SEARCH_LIMIT}"
    )
    last_error = "unknown error"
    for attempt in range(RETRIES + 1):
        try:
            with urllib.request.urlopen(target, timeout=timeout) as response:
                raw = response.read()
            doc = json.loads(raw.decode("utf-8"))
            if not isinstance(doc, dict) or doc.get("schema") != 1:
                raise RepoError("invalid search response from repository")
            matches = doc.get("matches")
            if not isinstance(matches, list):
                raise RepoError("invalid search response from repository")
            return {
                "matches": [
                    {
                        "name": match.get("name"),
                        "version": match.get("version"),
                        "release": match.get("release"),
                        "arch": match.get("arch"),
                        "file": match.get("file"),
                        "paths": list(match.get("paths") or []),
                    }
                    for match in matches
                    if isinstance(match, dict)
                ],
                "truncated": bool(doc.get("truncated")),
            }
        except urllib.error.HTTPError as exc:
            last_error = f"HTTP {exc.code}"
            if 400 <= exc.code < 500 and exc.code not in (408, 429):
                break
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_error = str(getattr(exc, "reason", exc))
        except (ValueError, UnicodeDecodeError) as exc:
            last_error = f"invalid response ({exc})"
        _retry_delay(attempt)
    raise RepoError(f"repository search unavailable: {last_error}")


# --------------------------------------------------------------------------
# Available packages (`yuer list <name>` repository section)
# --------------------------------------------------------------------------
def available(paths: Paths, pattern: str, *, arch: str | None = None) -> list[dict[str, Any]]:
    """Index entries whose package name matches ``pattern`` (substring)."""
    doc = load_cached_index(paths)
    needle = pattern.lower()
    arch = arch or platform.machine()
    rows: list[dict[str, Any]] = []
    for name in sorted(doc.get("packages") or {}):
        if needle not in name.lower():
            continue
        for entry in doc["packages"][name]:
            if entry.get("arch") != arch:
                continue
            rows.append(
                {
                    "name": name,
                    "version": entry.get("version"),
                    "release": entry.get("release"),
                    "arch": entry.get("arch"),
                    "size": entry.get("size"),
                    "file": entry.get("file"),
                }
            )
    return rows
