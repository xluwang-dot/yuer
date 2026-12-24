"""Command-line entry (V1). Usage:

    yuer <name-version>            find that directory under the staging root and
                                   pack it (implies pack)
    yuer pack <dir>                same, explicit form
    yuer install <pkg> [--yes] [--dry-run]
    yuer remove <name>
    yuer list [pattern]

Staging root resolution: ``--stage`` -> ``$YUER_STAGE`` -> ``$YUER_HOME/stage``
-> ``<repo>/stage``. The package name and version are split from the directory
name (``bison-3.8.2`` -> name=bison, version=3.8.2).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any

from . import config
from . import install as installer
from . import pack as packer
from .core.errors import UsageError, YuerError
from .core.lock import LockBusy, exclusive
from .core.paths import Paths

COMMANDS = ("pack", "install", "remove", "list")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="yuer",
        description="LFS/ChunOS binary package manager (t0009)",
        epilog="examples: yuer bison-3.8.2   |   yuer install bison-3.8.2-1.x86_64.chun --yes",
    )
    parser.add_argument("--root", default=os.environ.get("YUER_ROOT", "/"),
                        help="treat <dir> as the system root (test isolation)")
    parser.add_argument("--stage", default=None,
                        help="packaging staging root (default $YUER_STAGE or <repo>/stage)")
    parser.add_argument("--out", default=".",
                        help="output directory for the built package (default: current dir)")
    parser.add_argument("--no-strip", action="store_true", dest="no_strip",
                        help="skip pre-pack stripping (debugging; ELF is stripped by default)")
    parser.add_argument("--keep-debug", action="store_true", dest="keep_debug",
                        help="keep .dbg while stripping (default: drop it, dynamic symbol table only)")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--yes", action="store_true")
    parser.add_argument("--dry-run", action="store_true", dest="dry_run")
    parser.add_argument("--class", dest="class_", default=None,
                        help="package class core|port (required for pack, no default)")
    parser.add_argument("--depends", default=None,
                        help="required dependencies, comma separated, e.g. libnl,glibc>=2.44")
    parser.add_argument("--optional-deps", dest="optional_deps", default=None,
                        help="optional dependencies, comma separated")
    parser.add_argument("--hooks", default=None,
                        help="postinstall actions, comma separated, e.g. ldconfig,install-info")
    parser.add_argument("--preremove", default=None,
                        help="preremove actions, comma separated, e.g. install-info-remove")
    parser.add_argument("--source-url", dest="source_url", default=None)
    parser.add_argument("--source-sha256", dest="source_sha256", default=None)
    parser.add_argument("target", nargs="?",
                        help="directory name (bison-3.8.2) or command pack/install/remove/list")
    parser.add_argument("rest", nargs="*", help=argparse.SUPPRESS)
    return parser


def _ask_factory(enabled: bool):
    if not enabled:
        return None

    def ask(rel: str, old: str, new: str) -> str:
        print(f"\nyuer detected that this package is about to overwrite an existing config under /{rel} (contents differ):")
        print(f"  on disk:  {old}")
        print(f"  in package: {new}")
        print("[1] abort install")
        print(f"[2] overwrite (yuer will back up the original file as {os.path.basename(rel)}.old.N)")
        print("[3] keep existing (default)")
        while True:
            try:
                raw = input("> ").strip()
            except EOFError:
                return "keep"
            if raw == "" or raw == "3":
                return "keep"
            if raw == "1":
                return "abort"
            if raw == "2":
                return "overwrite"
            print("enter 1 / 2 / 3")

    return ask


def _resolve_dir(target: str, stage: str | None) -> str:
    """Absolute or contains a slash -> treat as a path; otherwise look under the
    staging root."""
    if os.path.isabs(target) or "/" in target:
        return os.path.abspath(os.path.expanduser(target))
    return os.path.join(config.stage_root(stage), target)


def _csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def _source(args: argparse.Namespace) -> dict[str, str] | None:
    url = args.source_url
    digest = args.source_sha256
    if not url and not digest:
        return None
    if not url:
        raise UsageError("--source-sha256 requires --source-url as well")
    doc = {"url": url}
    if digest:
        if not digest.startswith("sha256:"):
            digest = "sha256:" + digest
        doc["sha256"] = digest
    return doc


def _pack(target: str, args: argparse.Namespace, json_mode: bool) -> int:
    path = _resolve_dir(target, args.stage)
    if not os.path.isdir(path):
        raise UsageError(
            f"directory to pack not found: {path}\n"
            f"  staging root: {config.stage_root(args.stage)}\n"
            "  pass --stage <dir>; the directory name must be <name>-<version>, e.g. bison-3.8.2"
        )
    name, version = config.split_name_version(os.path.basename(path))
    reports: list = []
    out = packer.pack(
        path,
        name=name,
        version=version,
        out_dir=args.out,
        strip=not args.no_strip,
        keep_debug=args.keep_debug,
        report_out=reports,
        progress=not json_mode,
        class_=args.class_ or "",
        depends_required=_csv(args.depends),
        depends_optional=_csv(args.optional_deps),
        hooks_postinstall=_csv(args.hooks),
        hooks_preremove=_csv(args.preremove),
        source=_source(args),
    )
    report = reports[0] if reports else None
    if json_mode:
        payload = {"package": out, "name": name, "version": version}
        if report is not None:
            payload["strip"] = {
                "elf": report.elf,
                "dbg": report.dbg,
                "a": report.ar,
                "la": report.la,
                "unchanged": report.unchanged,
                "failed": report.failed,
                "note": report.note,
            }
        print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        if report is not None and (
            report.changed or report.unchanged or report.note or report.failed
        ):
            print(f"pre-pack processing: {report.summary()}", file=sys.stderr)
            for path_ in report.failed[:5]:
                print(f"  ! processing failed (original kept): {path_}", file=sys.stderr)
        print(out)
    return 0


def _run(args: argparse.Namespace, json_mode: bool) -> int:
    target = args.target
    if target is None:
        raise UsageError("missing argument: give a <name-version> directory, or pack/install/remove/list")
    if target not in COMMANDS:
        return _pack(target, args, json_mode)

    if target == "pack":
        if not args.rest:
            raise UsageError("usage: yuer pack <dir>")
        return _pack(args.rest[0], args, json_mode)

    paths = Paths(os.path.expanduser(args.root))

    if target == "install":
        if not args.rest:
            raise UsageError("usage: yuer install <package> [--yes] [--dry-run]")
        package = args.rest[0]
        if not args.yes and not args.dry_run and not sys.stdin.isatty():
            raise UsageError("non-interactive session requires --yes (/etc conflicts default to keep)")
        ask = _ask_factory(sys.stdin.isatty() and not args.yes)
        with exclusive(paths):
            result = installer.install(
                paths, package, yes=args.yes, dry_run=args.dry_run, ask=ask,
                argv=["yuer", "install", package], progress=not json_mode,
            )
        if json_mode:
            print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
            return 0
        if result.get("dry_run"):
            print(f"(dry-run) {result['name']} {result['version']}")
            print("actions: " + _counts(result.get("actions") or {}))
            for change in result.get("changes") or []:
                reason = change.get("reason") or "content differs"
                print(f"  {change['action']}: /{change['path']} ({reason})")
            for row in result.get("etc") or []:
                print(f"  /etc pending confirmation: /{row['path']} ({row.get('old')} -> {row.get('new')})")
            for warning in result.get("warnings") or []:
                print(f"  warning: {warning}")
            return 0
        print(f"installed {result['name']} {result['version']} (txn {result['txn']})")
        print("actions: " + _counts(result.get("actions") or {}))
        for warning in result.get("warnings") or []:
            print(f"  warning: {warning}")
        return 0

    if target == "remove":
        if not args.rest:
            raise UsageError("usage: yuer remove <name>")
        with exclusive(paths):
            result = installer.remove(
                paths, args.rest[0],
                argv=["yuer", "remove", args.rest[0]],
            )
        if json_mode:
            print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
            return 0
        print(f"removed {result['name']}, deleted {result['deleted']} files")
        for path in result.get("kept") or []:
            print(f"  kept: {path}")
        return 0

    if target == "list":
        pattern = args.rest[0] if args.rest else ""
        rows = installer.listing(paths, pattern)
        if json_mode:
            print(json.dumps(rows, ensure_ascii=False, indent=2, sort_keys=True))
            return 0
        if not rows:
            print("(no packages installed)")
            return 0
        print(f"{'Name':<20} {'Version':<14} {'Files':>5}  Installed")
        for row in rows:
            print(
                f"{row['name']:<20} {str(row.get('version') or ''):<14} "
                f"{str(row.get('files_count') or 0):>5}  {row.get('installed_at') or ''}"
            )
        return 0

    raise YuerError(f"unknown command: {target}")


def _counts(actions: dict[str, int]) -> str:
    if not actions:
        return "none"
    order = ("create_dir", "create", "replace", "delete", "keep", "noop")
    parts = [f"{key}={actions[key]}" for key in order if actions.get(key)]
    return ", ".join(parts) or "none"


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return _run(args, bool(args.json))
    except (packer.PackError, config.ConfigError) as exc:
        print(f"yuer: {exc}", file=sys.stderr)
        return 2
    except YuerError as exc:
        print(f"yuer: {exc}", file=sys.stderr)
        return int(getattr(exc, "code", 1))
    except LockBusy as exc:
        print(f"yuer: {exc}", file=sys.stderr)
        return 7
    except OSError as exc:
        print(f"yuer: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("yuer: interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
