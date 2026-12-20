# yuer (t0009 rework)

The **binary package manager** for LFS/ChunOS: turns "wild `make install`" into
"installations with a ledger — removable, auditable, rollback-capable". Pure
Python standard library + tar, zero third-party dependencies.

## Status

S1 (security core), S2 (packer) and S3 (the install loop: pack/install/remove/list)
are complete, **217 tests green**. S4 (the 88-package staging cheat sheet plus the
acceptance checklist) is still pending; the overall design lives in the project
task archive.

## Target workflow (LFS chapter 8, inside the chroot)

```sh
tar xf zlib-1.3.2.tar.xz && cd zlib-1.3.2
./configure --prefix=/usr        # run the book's command as-is, fully customizable
make
make DESTDIR=/root/yuer/stage/zlib-1.3.2 install   # the only change: add DESTDIR
yuer zlib-1.3.2                                    # strips automatically (keeps .dbg) + packs .chun
yuer install zlib-1.3.2-1.x86_64.chun
```

## Command surface (V1, implemented)

```
yuer <name-version>                         find the directory under the staging root and pack it
yuer pack <dir|abs-path>                    same, explicit form
yuer install <pkg> [--yes] [--dry-run]      install + ledger v2 (created automatically on first use)
yuer remove <name>                          uninstall
yuer list [pattern]                         query the ledger

python3 scripts/legacy/upgrade-ledger-v2.py [--root DIR] [--dry-run]   # one-shot: old ledger v1 -> v2
```

Global options: `--stage DIR` / `--out DIR` / `--root DIR` / `--json`.

## Development

```sh
python3 -m unittest discover -s tests
```

Security invariants and terminology follow the project conventions. The legacy
projects (t0005/yuer, t0005/yuer-metadata) are frozen read-only; this repository
forks their security core and leaves the book execution line behind.
