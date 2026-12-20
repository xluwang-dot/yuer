#!/usr/bin/env python3
"""Offline self-check: no network, never writes the real /, no root needed.

Run it at the repository root on the target machine:
``python3 scripts/selfcheck.py``. Only after everything PASSes should you move
to real chroot testing; on failure send the full output back.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)


def _version() -> str:
    path = os.path.join(ROOT, "VERSION")
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as fh:
            return fh.read().strip().replace("\n", " | ")
    return "VERSION file missing (unpacked source tree?)"


def main() -> int:
    ok = True
    print("== yuer selfcheck ==")
    print(f"repo:   {ROOT}")
    print(f"python: {sys.version.split()[0]}")
    print(f"version: {_version()}")
    print()

    try:
        from yuer import install as installer  # noqa: F401
        from yuer import pack as packer
        from yuer.core.audit import Audit
        from yuer.core.paths import Paths
        from yuer.core.store import PkgDB
    except Exception as exc:  # pragma: no cover
        print(f"[FAIL] import failed: {exc}")
        return 1
    print("[PASS] module imports")

    result = subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
        cwd=ROOT, capture_output=True, text=True, check=False,
        stdin=subprocess.DEVNULL,
    )
    if result.returncode == 0:
        print("[PASS] unit tests")
    else:
        ok = False
        print("[FAIL] unit tests")
        print((result.stderr or result.stdout)[-2000:])

    tmp = tempfile.mkdtemp(prefix="yuer-selfcheck-")
    try:
        stage = os.path.join(tmp, "stage", "demo-1.0", "usr", "bin")
        os.makedirs(stage)
        binary = os.path.join(stage, "hello")
        with open(binary, "wb") as fh:
            fh.write(b"#!/bin/sh\necho hi\n")
        os.chmod(binary, 0o755)
        package = packer.pack(
            os.path.dirname(os.path.dirname(stage)),
            name="demo", version="1.0", out_dir=tmp, class_="port",
        )
        paths = Paths(os.path.join(tmp, "root"))
        installer.install(paths, package)
        rows = installer.listing(paths)
        assert rows and rows[0]["name"] == "demo", rows
        assert os.path.isfile(os.path.join(tmp, "root/usr/bin/hello"))
        installer.remove(paths, "demo")
        assert not os.path.exists(os.path.join(tmp, "root/usr/bin/hello"))
        problems = Audit(paths).verify(PkgDB(paths).load().get("audit_head"))
        assert not problems, problems
        print("[PASS] pack/install/list/remove + audit chain")
    except Exception as exc:
        ok = False
        print(f"[FAIL] smoke test: {exc}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    print()
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
