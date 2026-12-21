# scripts/rebuild — reproducible package builds

One script per package: **extract → patch → build → stage → pack-deps → pack**,
ending with a distributable `.chun` in `$OUT`. Every script is idempotent —
rerunning it after a `rm -rf` regenerates the same package, which is exactly
why this directory exists (a cleanup once wiped `stage/` and `out/`, and the
only way back was replaying commands from a chat log).

## Usage

```sh
scripts/rebuild/make-ca.sh          # inside the chroot, as root
scripts/rebuild/p11-kit.sh
scripts/rebuild/libtasn1.sh
```

No arguments. The script prints the `pack-deps` parameters it used and the
produced `.chun` path.

## Overridable paths

| variable | default | meaning |
|---|---|---|
| `SRC` | `/sources` | where the source tarballs live |
| `STAGE_ROOT` | `/root/flow/stage` | DESTDIR staging root (one subdir per package) |
| `OUT` | `/root/flow/out` | where the `.chun` files are written |
| `YUER` | `/root/yuer` | the yuer checkout (for `pack-deps` + `yuer pack`) |

## Conventions

- `rm -rf "$STAGE"` first, so a rerun never mixes leftovers from a previous try.
- Package-specific BLFS patches live **inside** the script (make-ca's `mktemp`,
  p11-kit's anchor hook and symlink), so a rebuild cannot forget them.
- `--class` / `--depends` come from `scripts/pack-deps.py` (ELF `DT_NEEDED`
  scan + core list), never hand-written.
- Only `pack` — these scripts assume the package is already installed on this
  machine; they exist to produce `.chun` files for another machine.
- Keep script comments in English: this directory ships in the public repo.
