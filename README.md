# app-publish

Agent-oriented publishing and update lifecycle for Windows apps. Fill in one small
`publish.toml` manifest, then drive the app from a stateless CLI with stable JSON:
`plan`, `install` / `update`, `status`, `verify`, `rollback` and `uninstall`.

It is deliberately **not** a GUI installer builder, NSIS clone or MSIX wrapper. The
value is in the lifecycle and safety checks an agent needs:

- **Staged, versioned replacement** of a running app: copy to staging, verify hashes and
  PE resources, stop the app through a declared graceful quit hook, atomically swap
  directories, keep the previous version for `rollback`.
- **Process safety by installed path**: running processes are matched only by
  executable path under the app's install root, never by bare process name. Force-kill
  is an explicit `--force` and only terminates PIDs inside that directory.
- **Real shell identity**: Start Menu / Desktop / Startup `.lnk` shortcuts with target,
  arguments, working directory, icon, description and **AppUserModelID**; per-user (or
  per-machine) **Apps & Features** registration with a generated, hidden, self-deleting
  PowerShell uninstaller; `SHChangeNotify` refresh.
- **Capability-scoped OS state**: declarative HKCU registry values (for example per-user
  DirectShow/COM registration), user PATH entry for CLI tools, optional Private-profile
  firewall allow rules scoped to the installed executable. Elevated steps are shown in
  the plan, can be applied with normal UAC via `--elevate` (gsudo), or skipped with
  `--skip-elevated`.
- **Verification as a first-class command**: installed files and hashes, ownership
  marker, PE subsystem/architecture/icon resources, FileVersion vs declared version,
  multi-size `.ico` health, shortcut target/AUMID/metadata, ARP values, declared
  registry values, firewall rules, PATH entry, and an optional bounded launch smoke test
  that cleans up only the process it started. `verify --source` checks a build without
  installing it.
- **Install state and ownership**: a marker file inside every managed app directory plus
  `%LOCALAPPDATA%\app-publish\state\<id>.json`; per-app lock; refuses to overwrite or
  delete directories it did not create.

See `docs/DESIGN.md` for the lifecycle and invariants, `docs/MANIFEST.md` for every
manifest field, `docs/CLI.md` for commands/JSON/exit codes, `docs/RECIPES.md` for app-type
recipes, and `examples/` for ready manifests (MFTree, PencilBridge, Phonemic, Electron,
PyInstaller, CLI).

## Install

Requires Python 3.11+ on Windows (developed and tested on Python 3.12). Everything is
stdlib except optional Pillow for `app-publish icon build`. Shell integration uses the
built-in Windows PowerShell 5.1; no extra PowerShell modules are required.

```powershell
cd path\to\app-publish
python -m pip install -e .
app-publish --version
```

For development without installing: `$env:PYTHONPATH='path\to\app-publish\src'; python -m app_publish ...`.

## Quick start

```powershell
# 1. Preview actions without touching the real system (isolated sandbox)
app-publish plan --manifest examples\mftree\publish.toml --sandbox .tmp\sb --json

# 2. Install into the sandbox and verify
app-publish install --manifest examples\mftree\publish.toml --sandbox .tmp\sb --json
app-publish verify  --manifest examples\mftree\publish.toml --sandbox .tmp\sb --json

# 3. Real per-user install (no admin, no sandbox)
app-publish install --manifest publish.toml --json

# 4. Verify the installed app; test the build without installing it
app-publish verify --manifest publish.toml --json
app-publish verify --source --smoke --manifest publish.toml --json

# 5. Update / roll back / uninstall
app-publish update --manifest publish.toml --json
app-publish rollback --manifest publish.toml --json
app-publish uninstall --manifest publish.toml --json
```

Minimal manifest for a single native GUI exe:

```toml
schema = 1

[app]
id = "mgiv.MFTree"
name = "MFTree"
version = "0.1.0"
publisher = "mgiv"
description = "Fast NTFS storage analyser"
kind = "gui"                    # gui | tray | cli
launch = "mftree.exe"
icon = "assets/mftree.ico"

[source]
root = "."
build = ["cargo", "build", "--release", "--locked", "--bin", "mftree"]

[[payload]]
from = "target/release/mftree.exe"
to = "mftree.exe"

[[payload]]
from = "assets/mftree.ico"
to = "mftree.ico"

[windows]
start_menu = true
shortcut_icon = "mftree.ico"
aumid = "mgiv.MFTree"
console = "hybrid"              # console exe that detaches its console for GUI launches
```

## Commands

| Command | Purpose |
|---|---|
| `plan` | Desired-vs-current actions, blockers, elevation needs and migration conflicts (existing shortcut/ARP/sibling folder/port/firewall collisions); changes nothing |
| `install` / `update` | Idempotent install or update: stage → verify → quit app → atomic swap → registers shell integration → verify. Keeps one previous version |
| `status` | Installed version/files, running PIDs, shortcuts, ARP, registry, firewall, PATH, rollback availability, lock holder |
| `verify` | Installed verification checks. `--source` verifies the build payload without installing; `--smoke` runs a bounded launch test |
| `rollback` | Swaps the previous version back in, restores shortcuts/ARP/registry/firewall/PATH, then verifies |
| `uninstall` | Stops the app, removes files, shortcuts, ARP, declared registry, firewall rules, PATH and state. Keeps declared `data_dirs` unless `--purge`. Marker-last removal keeps failed uninstalls retryable; `--repair` handles an unmarked recorded leftover |
| `icon build` / `icon inspect` | Build a multi-size `.ico` (32-bit DIB entries ≤128 px, PNG 256) or inspect one |

All commands accept `--json`, `--manifest PATH` and `--sandbox DIR`. Useful flags:
`--dry-run` (`install`/`update`/`rollback`/`uninstall`), `--force` (explicit terminate),
`--quit-timeout SECS`, `--elevate` / `--skip-elevated`, `--no-verify`, `--launch`,
`--build`, `--purge`, `--repair`, `--source`, `--smoke`. See `docs/CLI.md`.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | OK (including "already current" and verifying after a repair) |
| 1 | Error (hook failed, ownership violation, leftovers, no previous version, build failed, …) |
| 2 | Usage or manifest error (`manifest_invalid`, `manifest_unknown_key`, `manifest_not_found`, …) |
| 3 | Verification or preflight failure (nothing was swapped on preflight failure) |
| 4 | Elevated steps required (`elevation_required` / `gsudo_missing`) |
| 5 | Per-app lock held by another run (`locked`) |
| 6 | App is running and cannot be gracefully stopped (`app_running` / `replace_blocked`) |

Errors are structured: `{"ok": false, "exit_code": 6, "error": {"code": "app_running", "message": "...", "details": {...}, "hints": [...]}}`.

## App shapes covered

| Shape | Example |
|---|---|
| Single native GUI exe (Rust/Rune, C++, Go, …) | `examples/mftree` |
| Tray app + Private-LAN server + firewall rule | `examples/pencilbridge` |
| .NET/Avalonia folder payload + sidecar DLL + per-user COM registry + user data dirs | `examples/phonemic` |
| Electron / Tauri unpacked folder | `examples/electron` |
| PyInstaller one-folder CLI tool (PATH entry, exit-based smoke) | `examples/python-pyinstaller` |
| Minimal single-exe CLI | `examples/cli` |

Recipes for each shape (icon embedding, console-subsystem split, quit hooks, elevation,
migrating from hand-written install scripts) are in `docs/RECIPES.md`.

**Already-installed apps from old scripts:** the existing hand-written installers for
MFTree, PencilBridge and Phonemic did not write app-publish's ownership marker, so
app-publish refuses to replace those folders (exit 1, `ownership_violation`). `plan`
reports those migrations in `conflicts`/`warnings` (old shortcut target, old ARP entry,
sibling install folder, process on a declared port, stale firewall rules). Run the old
`uninstall.ps1` / remove that directory first, or use a new app id, or test with
`--sandbox` first.

**Failed uninstall recovery:** files are removed before `.app-publish.json` markers, so a
locked/elevated executable leaves the install owned and retryable. The standalone ARP
uninstaller detects elevated copies by path, retries itself elevated once when needed, and
auto-repairs an unmarked directory whose contents match the recorded state; use
`app-publish uninstall --repair` (or the uninstaller's `-Repair`) when extra files are in
that directory.

## What is on disk

```
%LOCALAPPDATA%\Programs\<app.id>\
  app\                         live payload (shortcut target is app\<launch>)
  previous\                    previous version kept for rollback
  .staging\                    transient staging (removed when empty)
%LOCALAPPDATA%\app-publish\
  state\<app.id>.json          install state: hashes, owned paths, shortcuts, registry, firewall, previous snapshot
  uninstallers\<app.id>.ps1    generated hidden self-deleting Apps & Features uninstaller
  locks\<app.id>.lock          per-app mutual exclusion
  logs\uninstall-<app.id>.log  standalone uninstaller log (complete / failure details)
HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\<app.id>   Apps & Features entry
```

Per-machine (`windows.scope = "machine"`) uses `%ProgramFiles%\<app.id>`,
`%ProgramData%\app-publish`, the all-users Start Menu and HKLM; every step then requires
elevation. `--sandbox DIR` redirects all file roots and HKCU writes under `DIR`
(registry under `HKCU\Software\app-publish-sandbox\s<hash>`) and never touches the real
Start Menu, real uninstall registry or firewall.

## What it will not do

- **Pin to Start/taskbar** or reorder tiles: Windows blocks programmatic pinning. The
  tool creates the shortcut and tells you to pin it manually.
- **Bypass UAC or security controls**: no Defender exclusions, no SmartScreen bypass, no
  hidden elevation. `--elevate` uses gsudo (normal UAC); elevated work is visible in the
  plan.
- **Code signing / SmartScreen reputation**: out of scope in v1; unsigned local builds
  will still show "Unknown publisher" when distributed. Sign the payload before
  publishing if needed.
- **Be a full MSI/NSIS/WiX/MSIX engine or a resident auto-updater**: it is an on-demand
  CLI. Machine-wide services/drivers belong in a real installer.
- **Linux/macOS backends in this version**: Windows is implemented; `docs/RECIPES.md`
  sketches the Linux XDG mapping and marks macOS out of scope.

## Development

```powershell
cd path\to\app-publish
python -m pytest -q
```

The suite (72 tests) compiles tiny C# demo apps with the built-in Framework `csc.exe` and
runs everything against isolated `--sandbox` file roots and a hashed HKCU sandbox registry
prefix: manifest validation, PE/icon parsing, install/no-op/drift repair,
update/rollback, uninstall/purge, generated uninstaller, locked-file marker retention and
retry, auto-repair/`--repair`, migration-conflict detection, partial-install errors,
running-app block/graceful quit/force, path-scoped process matching, hooks,
registry/PATH/firewall planning (plus mocked PowerShell transactional firewall tests),
locks, smoke window ordering/title assertions and CLI envelopes. Tests require Pillow and
Windows PowerShell 5.1.

Layout: `src/app_publish/` (implementation), `tests/`, `examples/`, `docs/`.

## License

MIT — see [LICENSE](LICENSE).
