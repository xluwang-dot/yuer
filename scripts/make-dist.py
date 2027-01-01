#!/usr/bin/env python3
"""Build the offline distribution tarball: dist/yuer-<version>-<commit>.tar.gz

The target machine may have no network, no git, or even no system tar; this
package unpacks and runs with ``python3 -m yuer`` (packing/unpacking goes
through the Python standard library tarfile).
"""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import subprocess
import sys
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXCLUDE_DIRS = {".git", "__pycache__", ".pytest_cache", ".venv", "dist", "stage", "releasepks"}
EXCLUDE_SUFFIX = (".pyc", ".pyo", ".chun", ".yuerpkg", ".tar.gz")


def git(*args: str) -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", ROOT, *args], text=True, stderr=subprocess.DEVNULL
        ).strip()
    except Exception:
        return ""


def _built() -> str:
    """Build time. Pinned when ``SOURCE_DATE_EPOCH`` is set, making the output
    reproducible."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "").strip()
    if epoch.isdigit():
        import time

        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(epoch)))
    return subprocess.check_output(['date', '-u', '+%Y-%m-%dT%H:%M:%SZ'], text=True).strip()


def version_text() -> str:
    sys.path.insert(0, ROOT)
    from yuer import __version__

    commit = git("rev-parse", "--short", "HEAD") or "nogit"
    dirty = "dirty" if git("status", "--porcelain") else "clean"
    lines = [
        f"yuer {__version__}",
        f"commit: {commit} ({dirty})",
        f"built: {_built()}",
    ]
    return "\n".join(lines) + "\n"


def _filter(info: tarfile.TarInfo):
    parts = info.name.split("/")
    if any(part in EXCLUDE_DIRS for part in parts):
        return None
    if info.name.endswith(EXCLUDE_SUFFIX):
        return None
    info.uid = info.gid = 0
    info.uname = info.gname = "root"
    return info


def main() -> int:
    text = version_text()
    version = text.splitlines()[0].split()[1]
    commit = text.splitlines()[1].split()[1]
    dist = os.path.join(ROOT, "dist")
    os.makedirs(dist, exist_ok=True)
    target = os.path.join(dist, f"yuer-{version}-{commit}.tar.gz")

    payload = text.encode("utf-8")
    with open(target, "wb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as archive:
                info = tarfile.TarInfo("VERSION")
                info.size = len(payload)
                info.mode = 0o644
                info.mtime = 0
                info.uid = info.gid = 0
                info.uname = info.gname = "root"
                archive.addfile(info, io.BytesIO(payload))
                for name in sorted(os.listdir(ROOT)):
                    if name in EXCLUDE_DIRS or name == "VERSION":
                        continue
                    archive.add(
                        os.path.join(ROOT, name), arcname=name, filter=_filter
                    )

    digest = hashlib.sha256(open(target, "rb").read()).hexdigest()
    # VERSION is a build artifact: the on-disk copy stays identical to the copy
    # inside the tarball so selfcheck can read the real build info.
    with open(os.path.join(ROOT, "VERSION"), "w", encoding="utf-8") as fh:
        fh.write(text)
    print(target, flush=True)
    print(f"sha256:{digest}", flush=True)
    build_chun = os.path.join(ROOT, "scripts", "build-chun.sh")
    if os.path.isfile(build_chun):
        subprocess.run([build_chun], check=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
