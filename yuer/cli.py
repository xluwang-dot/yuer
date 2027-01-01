"""Command-line entry (0.3.0). Usage:

    yuer <name-version>            find that directory under the staging root and
                                   pack it (implies pack)
    yuer pack <dir>                same, explicit form
    yuer install <file.chun>       install a local package file
    yuer install <name>...         install/upgrade package names from the repository
    yuer remove <name>             uninstall (warns about reverse dependencies)
    yuer list [name]               installed packages (+ repository availability)
    yuer update                    refresh the index and upgrade installed packages
    yuer search <pattern>          filename search (ledger + repository API)
    yuer adapt <file.deb>          adapt a vendor .deb into a stage tree
                                   (ELF checks/fixes + script lists, optional --pack)

Staging root resolution: ``--stage`` -> ``$YUER_STAGE`` ->
``<workspace_dir>/dest`` (config.json, default ``/root/yuer_workspace``).
The package name and version are split from the directory
name (``bison-3.8.2`` -> name=bison, version=3.8.2).

``--yes`` is the default behaviour (non-interactive, ``/etc`` conflicts keep the
existing file); the flag is still accepted for compatibility.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import shutil
import sys
import tempfile
from typing import Any

from . import __version__
from . import config
from . import install as installer
from . import pack as packer
from . import repo as repolib
from .core.errors import PreconditionError, UsageError, YuerError
from .core.lock import LockBusy, exclusive
from .core.paths import Paths
from .core.store import PkgDB

COMMANDS = ("pack", "install", "remove", "list", "update", "search", "adapt")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="yuer",
        description="LFS/ChunOS binary package manager (t0009)",
        epilog="examples: yuer bison-3.8.2   |   yuer install bison-3.8.2-1.x86_64.chun"
               "   |   yuer update   |   yuer search libc.so",
    )
    parser.add_argument("--version", action="version",
                        version=f"yuer {__version__}")
    parser.add_argument("--root", default=os.environ.get("YUER_ROOT", "/"),
                        help="treat <dir> as the system root (test isolation)")
    parser.add_argument("--stage", default=None,
                        help="packaging staging root (default $YUER_STAGE or "
                             "<workspace_dir>/dest from config)")
    parser.add_argument("--out", default=None,
                        help="output directory for the built package "
                             "(default: <workspace_dir>/release from config)")
    parser.add_argument("--no-strip", action="store_true", dest="no_strip",
                        help="skip pre-pack stripping (debugging; ELF is stripped by default)")
    parser.add_argument("--keep-debug", action="store_true", dest="keep_debug",
                        help="keep .dbg while stripping (default: drop it, dynamic symbol table only)")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--yes", action="store_true",
                        help="accepted for compatibility; non-interactive is already the default")
    parser.add_argument("--dry-run", action="store_true", dest="dry_run")
    parser.add_argument("--class", dest="class_", default=None,
                        help="package class core|port (required for pack, no default)")
    parser.add_argument("--depends", default=None,
                        help="required dependencies, comma separated, e.g. libnl,glibc>=2.44")
    parser.add_argument("--optional-deps", dest="optional_deps", default=None,
                        help="optional dependencies, comma separated")
    parser.add_argument("--hooks", default=None,
                        help="postinstall entries (actions and/or trigger checks), comma separated, e.g. ldconfig,dir-exists:/run/x")
    parser.add_argument("--preinstall", default=None,
                        help="preinstall trigger checks, comma separated, e.g. user-exists:sshd,dir-exists:/var/lib/sshd")
    parser.add_argument("--preremove", default=None,
                        help="preremove actions, comma separated, e.g. install-info-remove")
    parser.add_argument("--release", type=int, default=None,
                        help="package release count as YYMMDDNN (e.g. 26122601); "
                             "default: auto = today's date + next count for this package (t0014)")
    parser.add_argument("--source-url", dest="source_url", default=None)
    parser.add_argument("--source-sha256", dest="source_sha256", default=None)
    parser.add_argument("--work", default=None,
                        help="adapt: work directory for the extracted package "
                             "(default: <workspace_dir>/work from config)")
    parser.add_argument("--ledger", default=None,
                        help="adapt: pkgdb.json used for dependency/script checks")
    parser.add_argument("--no-fix", dest="no_fix", action="store_true",
                        help="adapt: report only (do not fix the stage / ship scripts)")
    parser.add_argument("--pack", action="store_true",
                        help="adapt: pack the adapted stage with yuer pack when clean")
    parser.add_argument("--drop-files", dest="drop_files", default=None,
                        help="adapt: comma separated stage-relative files to drop")
    parser.add_argument("--script-overrides", dest="script_overrides", default=None,
                        help="adapt: directory with reviewed preinst/postinst/prerm/postrm")
    parser.add_argument("--externalize", nargs="?", const="*", default=None,
                        help="adapt: externalize bundled libs found in the ledger "
                             "(no value = all R4 candidates; or comma separated sonames)")
    parser.add_argument("target", nargs="?",
                        help="directory name (bison-3.8.2) or command pack/install/remove/list/update/search/adapt")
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


def _resolve_dir(target: str, stage: str | None, root: str = "/") -> str:
    """Absolute or contains a slash -> treat as a path; otherwise look under the
    staging root."""
    if os.path.isabs(target) or "/" in target:
        return os.path.abspath(os.path.expanduser(target))
    return os.path.join(config.stage_root(stage, root), target)


def _out_dir(args: argparse.Namespace) -> str:
    """Resolve ``--out``: explicit flag -> config workspace ``release/``."""
    return config.out_dir(args.out, args.root)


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


def _today_ymd() -> int:
    """Local date as ``YYMMDD`` (e.g. ``261227``) — the date half of a release."""
    day = datetime.date.today()
    return (day.year % 100) * 10000 + day.month * 100 + day.day


def _resolve_release(
    args: argparse.Namespace, name: str, version: str
) -> tuple[int, bool]:
    """Return ``(release, auto)``.

    An explicit ``--release`` always wins.  Otherwise the next ``YYMMDDNN`` for
    *today*, counting today's releases from three sources (t0014): the output
    directory, the ledger and the cached repository index.  All three reads are
    best-effort — an unreadable source must never block a pack.
    """
    if args.release is not None:
        return args.release, False
    paths = Paths(os.path.expanduser(args.root))
    used: list[int] = list(packer.releases_in_out(_out_dir(args), name, version))
    try:
        entry = (PkgDB(paths).load().get("packages") or {}).get(name)
        if entry and entry.get("release") is not None:
            used.append(int(entry["release"]))
    except Exception:
        pass
    try:
        index = repolib.load_cached_index(paths)
        for row in (index.get("packages") or {}).get(name) or []:
            if row.get("release") is not None:
                used.append(int(row["release"]))
    except Exception:
        pass
    return packer.auto_release(name, version, today=_today_ymd(), used=used), True


def _pack(target: str, args: argparse.Namespace, json_mode: bool) -> int:
    path = _resolve_dir(target, args.stage, args.root)
    if not os.path.isdir(path):
        raise UsageError(
            f"directory to pack not found: {path}\n"
            f"  staging root: {config.stage_root(args.stage, args.root)}\n"
            "  pass --stage <dir>; the directory name must be <name>-<version>, e.g. bison-3.8.2"
        )
    name, version = config.split_name_version(os.path.basename(path))
    release, auto = _resolve_release(args, name, version)
    if auto:
        print(f"release: {release} (auto)", file=sys.stderr)
    reports: list = []
    out = packer.pack(
        path,
        name=name,
        version=version,
        release=release,
        out_dir=_out_dir(args),
        strip=not args.no_strip,
        keep_debug=args.keep_debug,
        report_out=reports,
        progress=not json_mode,
        class_=args.class_ or "",
        depends_required=_csv(args.depends),
        depends_optional=_csv(args.optional_deps),
        hooks_postinstall=_csv(args.hooks),
        hooks_preremove=_csv(args.preremove),
        hooks_preinstall=_csv(args.preinstall) or None,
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


# --------------------------------------------------------------------------
# Local package install
# --------------------------------------------------------------------------
GREEN = "\x1b[32m"
RESET = "\x1b[0m"


def _paint_green(text: str) -> str:
    try:
        tty = sys.stderr.isatty()
    except Exception:
        tty = False
    return f"{GREEN}{text}{RESET}" if tty else text


def _print_action_required(
    entries: list[dict[str, Any]], paths: Paths | None = None
) -> None:
    """Print the green prompt for unmet trigger checks (with the script text)."""
    for entry in entries or []:
        checks = entry.get("checks") or []
        phase = entry.get("phase") or "?"
        package = entry.get("package") or ""
        script = entry.get("script")
        lines = [f"[action required] {package + ' ' if package else ''}{phase} check not satisfied:"]
        lines.extend(f"  - {check}" for check in checks)
        lines.append("Run this once as root, then re-run the install command:")
        if script:
            lines.append(f"----- {script} -----")
            text = entry.get("script_text")
            if text is None and paths is not None:
                try:
                    with open(
                        os.path.join(paths.root, script),
                        encoding="utf-8",
                        errors="replace",
                    ) as handle:
                        text = handle.read()
                except OSError:
                    text = None
            if text is not None:
                lines.append(text.rstrip("\n"))
            lines.append("-" * (len(str(script)) + 12))
        print(_paint_green("\n".join(lines)), file=sys.stderr)


def _print_precondition(exc: PreconditionError) -> None:
    _print_action_required(
        [
            {
                "phase": exc.phase,
                "package": exc.package,
                "checks": exc.checks,
                "script": exc.script,
                "script_text": exc.script_text,
            }
        ]
    )


def _interactive(json_mode: bool) -> bool:
    if json_mode:
        return False
    try:
        return bool(sys.stdin.isatty())
    except Exception:
        return False


def _script_prompt(paths: Paths):
    """Interactive I/Y/N prompt for hook scripts (t0009)."""

    def ask(
        phase: str,
        package: str,
        checks: list[str],
        script: str | None,
        script_text: str | None,
        allow_run: bool,
    ) -> str:
        _print_action_required(
            [
                {
                    "phase": phase,
                    "package": package,
                    "checks": checks,
                    "script": script,
                    "script_text": script_text,
                }
            ]
        )
        can_run = bool(allow_run and script)
        if phase == "postinstall":
            options = (
                "[I] ignore" + ("  [Y] run script" if can_run else "") + "  (default I)"
            )
            default = "ignore"
        else:
            options = (
                "[I] ignore"
                + ("  [Y] run script" if can_run else "")
                + "  [N] exit  (default N)"
            )
            default = "abort"
        while True:
            print(
                _paint_green(f"Choose: {options} > "),
                end="",
                file=sys.stderr,
                flush=True,
            )
            try:
                raw = input()
            except EOFError:
                return default
            choice = raw.strip().upper()
            if not choice:
                return default
            if choice == "I":
                return "ignore"
            if choice == "Y" and can_run:
                return "run"
            if choice == "N" and phase != "postinstall":
                return "abort"
            print("invalid choice", file=sys.stderr)

    return ask


def _print_install_result(result: dict[str, Any], paths: Paths | None = None) -> None:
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
        return
    print(f"installed {result['name']} {result['version']} (txn {result['txn']})")
    print("actions: " + _counts(result.get("actions") or {}))
    for warning in result.get("warnings") or []:
        print(f"  warning: {warning}")
    _print_action_required(result.get("actions_required") or [], paths)


def _install_local(paths: Paths, package: str, args: argparse.Namespace, json_mode: bool) -> int:
    # ``--yes`` is the default: /etc conflicts keep the existing file, no prompt.
    prompt = _script_prompt(paths) if _interactive(json_mode) else None
    with exclusive(paths):
        result = installer.install(
            paths, package, yes=True, dry_run=args.dry_run, ask=None,
            argv=["yuer", "install", package], progress=not json_mode,
            script_prompt=prompt,
        )
    if json_mode:
        print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
        return 0
    _print_install_result(result, paths)
    return 0


# --------------------------------------------------------------------------
# Repository-backed install / update
# --------------------------------------------------------------------------
def _print_plan(plan: dict[str, Any], *, mode: str) -> None:
    rows = plan.get("plan") or []
    if "index_updated" in plan:
        state = "updated" if plan["index_updated"] else "up to date"
        print(f"repository: {plan['repo']} (index {state}, {plan.get('packages')} packages)")
    else:
        print(f"repository: {plan['repo']}")
    if not rows:
        print("everything up to date" if mode == "update" else "nothing to do")
    else:
        total = sum(int(row.get("size") or 0) for row in rows)
        print(f"plan: {len(rows)} packages, {total} bytes")
        for row in rows:
            change = f"{row['from']} -> {row['to']}" if row.get("from") else f"new {row['to']}"
            print(f"  {row['name']} {change}  {row['size']} B  {row['file']}")
    for warning in plan.get("warnings") or []:
        print(f"  warning: {warning}")
    for item in plan.get("skipped") or []:
        reason = item.get("reason")
        if reason == "already up to date":
            continue
        print(f"  skip: {item.get('name')} ({reason})")


def _run_repo_plan(
    paths: Paths,
    plan: dict[str, Any],
    args: argparse.Namespace,
    json_mode: bool,
    *,
    mode: str,
    argv: list[str],
    extra: dict[str, Any] | None = None,
) -> int:
    """Download and install a repository plan (caller holds the write lock)."""
    rows = plan.get("plan") or []
    base: dict[str, Any] = {
        "dry_run": bool(args.dry_run),
        "repo": plan["repo"],
        "plan": [repolib.public_row(row) for row in rows],
        "skipped": plan.get("skipped") or [],
        "warnings": plan.get("warnings") or [],
    }
    if extra:
        base.update(extra)

    if args.dry_run:
        if json_mode:
            payload = {**base, "results": [], "actions_required": [], "installed": 0, "updated": 0}
            print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            _print_plan(plan, mode=mode)
        return 0

    if not rows:
        if json_mode:
            payload = {**base, "results": [], "actions_required": [], "installed": 0, "updated": 0}
            print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            _print_plan(plan, mode=mode)
        return 0

    if not json_mode:
        for warning in plan.get("warnings") or []:
            print(f"  warning: {warning}")

    temp_dir = tempfile.mkdtemp(
        prefix="yuer-update-" if mode == "update" else "yuer-install-"
    )
    results: list[dict[str, Any]] = []
    actions_required: list[dict[str, Any]] = []
    installed_count = 0
    upgraded_count = 0
    try:
        files = repolib.download_plan(
            rows, plan["repo"], temp_dir, progress=not json_mode
        )
        prompt = _script_prompt(paths) if _interactive(json_mode) else None
        # All preinstall trigger checks are evaluated before installing anything.
        pre_warnings: list[str] = []
        for package_file in files:
            pre_warnings.extend(
                installer.preinstall_precheck(paths, package_file, prompt=prompt)
            )
        if pre_warnings:
            base["warnings"] = list(base.get("warnings") or []) + pre_warnings
            if not json_mode:
                for warning in pre_warnings:
                    print(f"  warning: {warning}")
        for row, package_file in zip(rows, files):
            result = installer.install(
                paths, package_file, yes=True, dry_run=False, ask=None,
                argv=argv, progress=not json_mode,
                script_prompt=prompt, preinstall_checked=True,
            )
            results.append(
                {
                    "name": row["name"],
                    "from": row.get("from"),
                    "to": row.get("to"),
                    "result": result,
                }
            )
            for item in result.get("actions_required") or []:
                actions_required.append({"package": row["name"], **item})
            if row.get("from") is None:
                installed_count += 1
            else:
                upgraded_count += 1
            if not json_mode:
                if row.get("from") is None:
                    print(f"installed {row['name']} {row['to']} (txn {result.get('txn')})")
                else:
                    print(
                        f"upgraded {row['name']} {row['from']} -> {row['to']}"
                        f" (txn {result.get('txn')})"
                    )
                for warning in result.get("warnings") or []:
                    print(f"  warning: {warning}")
                _print_action_required(result.get("actions_required") or [], paths)
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

    if json_mode:
        payload = {
            **base,
            "results": results,
            "actions_required": actions_required,
            "installed": installed_count,
            "updated": upgraded_count,
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
    elif mode == "update":
        print(f"updated {upgraded_count} packages, installed {installed_count} new packages")
    else:
        print(f"installed {installed_count} packages, upgraded {upgraded_count} packages")
    return 0


def _repo_install(paths: Paths, names: list[str], args: argparse.Namespace, json_mode: bool) -> int:
    with exclusive(paths):
        plan = repolib.build_plan(paths, names=names)
        return _run_repo_plan(
            paths, plan, args, json_mode,
            mode="install", argv=["yuer", "install", *names],
        )


def _repo_update(paths: Paths, args: argparse.Namespace, json_mode: bool) -> int:
    with exclusive(paths):
        fetched = repolib.fetch_index(paths)
        plan = repolib.build_plan(paths, names=None)
        extra = {
            "index_updated": bool(fetched.get("updated")),
            "packages": fetched.get("packages"),
            "generated_at": fetched.get("generated_at"),
        }
        plan["index_updated"] = extra["index_updated"]
        plan["packages"] = extra["packages"]
        return _run_repo_plan(
            paths, plan, args, json_mode,
            mode="update", argv=["yuer", "update"], extra=extra,
        )


# --------------------------------------------------------------------------
# Search / list
# --------------------------------------------------------------------------
def _run_search(paths: Paths, pattern: str, json_mode: bool) -> int:
    local = repolib.search_local(paths, pattern)
    remote = None
    remote_error = None
    if repolib.repo_url(paths):
        try:
            remote = repolib.search_remote(paths, pattern)
        except YuerError as exc:
            remote_error = str(exc)
    payload = {
        "pattern": pattern,
        "local": local,
        "remote": remote,
        "remote_error": remote_error,
    }
    if json_mode:
        print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
        return 0
    print(f"local matches for {pattern!r}:")
    if not local:
        print("  (none)")
    for item in local:
        for path in item.get("paths") or []:
            print(f"  {item.get('name')} {item.get('version')}: {path}")
    if remote is not None:
        print(f"repository matches for {pattern!r}:")
        matches = remote.get("matches") or []
        if not matches:
            print("  (none)")
        for match in matches:
            for path in match.get("paths") or []:
                print(f"  {match.get('name')} {match.get('version')}: {path}")
        if remote.get("truncated"):
            print("  (truncated)")
    elif remote_error:
        print(f"repository search unavailable: {remote_error}")
    return 0


def _run_list(paths: Paths, pattern: str, json_mode: bool) -> int:
    rows = installer.listing(paths, pattern)
    available_rows: list[dict[str, Any]] | None = None
    repo_error: str | None = None
    if pattern:
        try:
            available_rows = repolib.available(paths, pattern)
        except YuerError as exc:
            repo_error = str(exc)
    if json_mode:
        if pattern:
            payload = {
                "installed": rows,
                "available": available_rows or [],
            }
            if repo_error:
                payload["repo_error"] = repo_error
            print(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))
        else:
            print(json.dumps(rows, ensure_ascii=False, indent=2, sort_keys=True))
        return 0
    if not rows:
        print("(no packages installed)")
    else:
        print(f"{'Name':<20} {'Version':<14} {'Files':>5}  Installed")
        for row in rows:
            print(
                f"{row['name']:<20} {str(row.get('version') or ''):<14} "
                f"{str(row.get('files_count') or 0):>5}  {row.get('installed_at') or ''}"
            )
    if pattern:
        if available_rows is not None:
            print("available in repository:")
            if not available_rows:
                print("  (none)")
            for row in available_rows:
                print(
                    f"  {row['name']:<20} {str(row.get('version') or ''):<14} "
                    f"{str(row.get('release') or ''):<3} {row.get('arch') or '':<10} "
                    f"{row.get('size') or 0:>10} B  {row.get('file') or ''}"
                )
        elif repo_error:
            print(f"available: ({repo_error})")
    return 0


def _adapt(args: argparse.Namespace, json_mode: bool) -> int:
    from . import adapt as adaptlib
    where = os.path.expanduser(args.root)
    if not args.rest:
        raise UsageError(
            "usage: yuer adapt <file.deb> [--work DIR] [--ledger FILE] [--no-fix] [--pack]"
        )
    if len(args.rest) > 1:
        raise UsageError("yuer adapt accepts one package file at a time")
    if args.no_fix and args.pack:
        raise UsageError("--no-fix cannot be combined with --pack")
    package = args.rest[0]
    work = config.work_dir(args.work, args.root)
    ledger = args.ledger or adaptlib.default_ledger(where)
    externalize = None
    if args.externalize is not None:
        externalize = (
            ["*"] if args.externalize == "*"
            else _csv(args.externalize)
        )
    result = adaptlib.adapt_deb(
        package,
        work=work,
        ledger=ledger,
        fix=not args.no_fix,
        pack=False,
        drop_files=_csv(args.drop_files) if args.drop_files else None,
        script_overrides=args.script_overrides,
        externalize=externalize,
    )
    meta = result.get("package_meta") or {}
    packed = None
    if args.pack and not result["blockers"]:
        release, auto = _resolve_release(args, meta["name"], meta["version"])
        if auto:
            print(f"release: {release} (auto)", file=sys.stderr)
        depends = sorted(
            {provider for provider in (result["deps"].get("ok_ledger") or {}).values()}
        )
        for extra in _csv(args.depends):
            if extra not in depends:
                depends.append(extra)
        kwargs: dict[str, Any] = dict(
            name=meta["name"],
            version=meta["version"],
            release=release,
            class_=args.class_ or "port",
            depends_required=depends,
            out_dir=_out_dir(args),
            strip=not args.no_strip,
            keep_debug=args.keep_debug,
            progress=not json_mode,
        )
        if meta.get("arch"):
            kwargs["arch"] = meta["arch"]
        packed = packer.pack(result["stage"], **kwargs)
    result["packed"] = packed

    if json_mode:
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0 if not result["blockers"] else 1

    adaptlib.auditlib._print_deb(result)
    print(f"adapt: stage {result['stage']}")
    for change in result.get("fixes") or []:
        print(f"  fix: {change}")
    for script in result.get("shipped_scripts") or []:
        print(f"  script: {script}")
    blockers = result.get("blockers") or []
    if blockers:
        print(f"blockers ({len(blockers)}):")
        for blocker in blockers:
            print(f"  - {blocker}")
    if packed:
        print(f"packed: {packed}")
    elif args.pack and blockers:
        print("not packed: blockers remain", file=sys.stderr)
    return 0 if not result["blockers"] else 1


def _run(args: argparse.Namespace, json_mode: bool) -> int:
    target = args.target
    if target is None:
        raise UsageError(
            "missing argument: give a <name-version> directory, or pack/install/remove/list/update/search"
        )
    if target not in COMMANDS:
        return _pack(target, args, json_mode)

    if target == "pack":
        if not args.rest:
            raise UsageError("usage: yuer pack <dir>")
        return _pack(args.rest[0], args, json_mode)

    if target == "adapt":
        return _adapt(args, json_mode)

    paths = Paths(os.path.expanduser(args.root))

    if target == "install":
        if not args.rest:
            raise UsageError("usage: yuer install <package|name>... [--dry-run]")
        items = list(args.rest)
        local = [item for item in items if "/" in item or item.endswith(".chun")]
        if local and len(local) != len(items):
            raise UsageError("cannot mix package names and .chun files in one install")
        if local:
            if len(items) > 1:
                raise UsageError("yuer install accepts one local .chun file at a time")
            return _install_local(paths, items[0], args, json_mode)
        return _repo_install(paths, items, args, json_mode)

    if target == "update":
        return _repo_update(paths, args, json_mode)

    if target == "search":
        if not args.rest:
            raise UsageError("usage: yuer search <pattern>")
        return _run_search(paths, " ".join(args.rest), json_mode)

    if target == "remove":
        if not args.rest:
            raise UsageError("usage: yuer remove <name>")
        prompt = _script_prompt(paths) if _interactive(json_mode) else None
        with exclusive(paths):
            result = installer.remove(
                paths, args.rest[0],
                argv=["yuer", "remove", args.rest[0]],
                script_prompt=prompt,
            )
        if json_mode:
            print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))
            return 0
        print(f"removed {result['name']}, deleted {result['deleted']} files")
        for path in result.get("kept") or []:
            print(f"  kept: {path}")
        for warning in result.get("warnings") or []:
            print(f"  warning: {warning}")
        return 0

    if target == "list":
        pattern = args.rest[0] if args.rest else ""
        return _run_list(paths, pattern, json_mode)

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
    except PreconditionError as exc:
        if getattr(exc, "prompted", False):
            print(f"yuer: {exc}", file=sys.stderr)
        else:
            _print_precondition(exc)
        return int(getattr(exc, "code", 4))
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
