# yuer (t0009 rework)

The **binary package manager** for LFS/ChunOS: turns "wild `make install`" into
"installations with a ledger — removable, auditable, rollback-capable". Pure
Python standard library + tar, zero third-party dependencies.

## Status

S1 (security core), S2 (packer) and S3 (the install loop: pack/install/remove/list)
are complete; 0.3.0 adds the repository client (`update`/`install <name>`/`search`,
`list <name>` availability, `remove` reverse-dependency warnings). S4 (the
88-package staging cheat sheet plus the acceptance checklist) is still pending;
the overall design lives in the project task archive.

## Target workflow (LFS chapter 8, inside the chroot)

```sh
tar xf zlib-1.3.2.tar.xz && cd zlib-1.3.2
./configure --prefix=/usr        # run the book's command as-is, fully customizable
make
make DESTDIR=/root/yuer_workspace/dest/zlib-1.3.2 install   # the only change: add DESTDIR
yuer zlib-1.3.2                                    # strips automatically (keeps .dbg) + packs .chun
yuer install zlib-1.3.2-1.x86_64.chun
```

## Command surface (0.3.0)

```
yuer <name-version>                         find the directory under the staging root and pack it
yuer pack <dir|abs-path>                    same, explicit form
yuer install <file.chun>                    install a local package file
yuer install <name>...                      install/upgrade package names from the repository
yuer remove <name>                          uninstall (warns when other packages depend on it)
yuer list [name]                            installed packages (+ repository availability)
yuer update                                 refresh the index and upgrade installed packages
yuer search <pattern>                       filename search (local ledger + repository API)
yuer adapt <file.deb> [--work DIR] [--ledger FILE] [--no-fix] [--pack]
                    [--drop-files a,b] [--script-overrides DIR] [--externalize[=LIST]]
                                            adapt a vendor .deb: ELF containment/R4 audit,
                                            auto-fix RUNPATH/global libs/scripts, optional pack;
                                            drop reviewed files, override maintainer scripts,
                                            externalize bundled libs the ledger provides

python3 scripts/legacy/upgrade-ledger-v2.py [--root DIR] [--dry-run]   # one-shot: old ledger v1 -> v2
scripts/build-chun.sh                       # self package: dist/yuer-<ver>-<YYMMDDNN>.<arch>.chun
                                            # (scripts/make-dist.py runs it automatically)
```

Configuration lives in `<root>/etc/yuer/config.json`:

```json
{
  "config_schema": 1,
  "repo": "https://repo.example/chunos",
  "workspace_dir": "/root/yuer_workspace"
}
```

`config_schema` and `repo` are optional except for repository commands; a
missing file uses the defaults (`workspace_dir` defaults to
`<root>/root/yuer_workspace`), while an existing broken file is an error.
`workspace_dir` derives `src/ dest/ release/ script/ work/`: `dest/` is the
default staging root (`--stage` / `$YUER_STAGE` override), `release/` the
default output directory (`--out` override) and `work/` the `yuer adapt` work
dir (`--work` override).

`yuer update` fetches `<repo>/index.json` into `<root>/var/lib/yuer/server/`
(`index.json` + `index.meta.json`) and then upgrades every installed package to
the repository's latest version. `yuer install <name>` uses the cached index
(four local checks; run `yuer update` first when missing) and closes required
dependencies locally. `--yes` is the default behaviour (non-interactive,
`/etc` conflicts keep the existing file).

Global options: `--stage DIR` / `--out DIR` / `--work DIR` / `--root DIR` / `--json` / `--version`.

## Hooks: actions, trigger checks, scripts (0.4.0)

`manifest.json` `hooks.<phase>` entries are either whitelisted **actions** that
yuer runs itself (`ldconfig`, `udev-reload`, `sysusers`, ...) or **trigger
checks** (`user-exists:sshd`, `dir-exists:/var/lib/sshd`, `uid-eq:sshd:50`, ...).
When a check is not satisfied, yuer prints the script shipped at
`usr/share/yuer/actions/<pkg>/<phase>.sh` for the user to run — yuer never
executes package scripts.

- `preinstall` checks run before anything is written; when a check fails (or the
  package ships `preinstall.sh` without checks) an interactive prompt offers
  `I` ignore / `Y` run the script then continue / `N` exit (default N, exit 4);
- `postinstall` runs after commit; the prompt offers `I` ignore (default) /
  `Y` run the script; the install still succeeds and `--json` carries
  `actions_required` when unanswered;
- `Y` runs the shown script with `/bin/sh` (only when `--root /`), printing
  `running <script> ...` and streaming the script's output live to stderr
  (300s timeout; Ctrl-C kills the script); non-interactive sessions never run
  scripts (preinstall falls back to N, exit 4);
- `preremove` scripts are prompted the same way before removal (I/Y/N);
- actions fail soft: a missing tool or a failing command is a warning (W);
- packing: `yuer pack ... --preinstall "user-exists:sshd,dir-exists:/var/lib/sshd"`
  and `--hooks "ldconfig,dir-exists:/run/sshd"`;
  `--release 26122601` sets the integer release (`YYMMDDNN`: 2026-12-26 #1),
  so a same-version repack is recognized by `yuer update`;
  **the default is auto since 0.4.4 (t0014)** — today's `YYMMDD` plus one past
  the highest count already used *today* for that package (counted from the
  output directory, the ledger and the cached repo index), so the counter
  resets across days; pass `--release` to override.

Full convention: `docs/actions.md` (dev tree).

## Development

```sh
python3 -m unittest discover -s tests
```

Security invariants and terminology follow the project conventions. The legacy
projects (t0005/yuer, t0005/yuer-metadata) are frozen read-only; this repository
forks their security core and leaves the book execution line behind.
