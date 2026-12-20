# Design and safety invariants

## Why this shape

Agents can already build an exe and copy a file. What repeatedly broke in practice
(MFTree/PencilBridge and the Phonemic update run) was everything *around* the copy:

- replacing a running, locked executable and a tray app whose window close only hides it;
- knowing whether the Start Menu app actually runs the new build versus a stale `dist`;
- shortcut identity (target/workdir/icon/description/AppUserModelID) and Apps & Features
  registration that a real uninstaller cleans up;
- icon resource/version metadata mismatches that only show up after install;
- per-user COM/DirectShow registry, firewall Block-vs-Allow rules, per-user certificate and
  data folders;
- doing all of it again on update, safely, with rollback and machine-readable output.

`app-publish` is therefore a stateless, on-demand lifecycle CLI with a declarative
manifest, not a resident updater or a general-purpose installer framework.

## Module map

| Module | Responsibility |
|---|---|
| `manifest.py` | TOML load, strict validation, payload expansion (files/dirs/globs, PDB exclusion, hashes), firewall/registry/hooks/verify parsing |
| `environment.py` | Paths and registry hive for user/machine scope; `--sandbox` isolation |
| `pe.py` | PE headers, resource directory traversal, RT_GROUP_ICON sizes, version.dll strings + fixed version |
| `icons.py` | `.ico` entry parsing/health, DIB+PNG multi-size icon builder |
| `win_shell.py` | PowerShell 5.1 bridge (base64 JSON, nested values converted to hashtables) for shortcuts/AUMID via `IPropertyStore`, `SHChangeNotify`, transactional firewall ensure/query/scan |
| `win_registry.py` | Thin winreg wrapper (read/write/delete/prune/PATH entries/subkey enumeration) |
| `processes.py` | Toolhelp snapshot + `QueryFullProcessImageNameW` path-scoped process matching, terminate/wait, visible-window enumeration, netstat-based port listener owners |
| `planning.py` | Context, desired state (shortcuts/registry/firewall/PATH/ARP), state snapshots, live integration diff, install plan, elevation reasons, migration/conflict detection |
| `verification.py` | Check functions, installed/source verification, smoke test with primary-window ordering and title assertion |
| `engine.py` | Execution: locks, staging, swap, integrations, hooks, install/update, rollback, uninstall, status, launch, build |
| `uninstaller.py` | Standalone PowerShell uninstaller generator embedded in Apps & Features |
| `lock.py` | Per-app lock file with stale-owner recovery |
| `state.py` | State JSON + ownership marker read/write/checks, marker-last tree removal, unmarked-leftover recognition |
| `cli.py` | argparse surface, JSON/human rendering, elevation re-exec |

## Install state

`%LOCALAPPDATA%\app-publish\state\<id>.json` (`ProgramData` for machine scope):

```json
{
  "schema": 1,
  "app": {"id": "...", "name": "...", "publisher": "...", "description": "...", "homepage": "", "version": "...", "kind": "gui"},
  "manifest": {"path": "...", "sha256": "..."},
  "install": {"dir": "...\\Programs\\<id>", "app_dir": "...\\app", "scope": "user", "marker_token": "...", "installed_at": "...", "installed_date": "yyyyMMdd", "updated_at": "..."},
  "quit": {"args": ["--quit"], "timeout_secs": 8},
  "payload": {"launch": ["app.exe"], "working_dir": "{appdir}", "files": [{"path": "...", "sha256": "...", "size": 0}], "bytes": 0},
  "shell": {"shortcuts": [{"kind": "start_menu", "path": "...", "target": "...", "arguments": "", "working_dir": "...", "description": "...", "icon_location": "...", "aumid": "...", "window_style": 1}], "uninstall_key": {"hive": "HKCU", "key": "..."}, "uninstaller": "...", "uninstaller_command": "...", "quiet_uninstaller_command": "...", "display_icon": "...", "uninstaller_sha256": "..."},
  "registry": [{"hive": "HKCU", "key": "...", "full_key": "...", "value": "", "type": "string", "data": "..."}],
  "firewall": {"exe_path": "...", "rules": [{"name": "...", "display_name": "...", "direction": "inbound", "action": "allow", "protocol": "tcp", "ports": [8770], "profile": "private", "description": "..."}]},
  "path": {"hive": "HKCU", "key": "Environment", "entry": "...\\app"},
  "hooks": {"post_install": [{"run": ["..."], "elevated": false, "timeout_secs": 120}]},
  "data_dirs": ["...\\Documents\\Phonemic", "...\\AppData\\Phonemic"],
  "pending_elevated": [],
  "previous": null,
  "state_file": "...",
  "installed_at": "...",
  "updated_at": "..."
}
```

`previous` is a complete snapshot of the prior state (without nested `previous`). `status`
and `verify` reconcile recorded expectations with live OS state rather than trusting the
file.

## Directory layout and atomic swap

```
<programs_root>\<id>\
  app\          live payload; shortcut target is app\<launch>
  previous\     last version for rollback
  .staging\     temporary staging dirs on the same volume
```

Install/update with payload changes:

1. Check ownership of `app`/`previous` (marker `.app-publish.json` with `id`; every
   directory is under `programs_root\<id>`). Missing marker → `ownership_violation`.
2. Stop running processes (`pids_under` install dir): if `quit` is declared, run
   `[installed exe, *quit_args]` and wait up to timeout; if PIDs remain, terminate only
   those PIDs when `--force`; otherwise raise `app_running` (exit 6) before touching files.
3. Stage every payload file into `.staging\stage-<uuid>`, re-hashing each copied file;
   write the ownership marker.
4. Preflight the staged tree with the same PE/icon/version checks used by verify (source
   icon, shortcut icon, arch, subsystem, version match). Failure removes the stage and
   returns exit 3 `preflight_failed`; the installed version is untouched.
5. Run `pre_update` hooks (failure removes the stage).
6. Swap: remove old `previous`; rename `app` → `previous`; rename `stage` → `app`. If the
   second rename fails, the first is reversed. A locked `app` rename fails with
   `replace_blocked` (exit 6) and leaves the old install intact.
7. Save state immediately after the swap so a later integration failure is visible and
   repairable rather than leaving stale state pointing at new files.
8. Apply integrations (only what changed), save state, verify. If an integration raises
   after any step completed, the error carries `details.partial=true`, `applied` step ids,
   the step trace and `state_saved`, and a hint to re-run install/update to reconcile.

A same-version update that changes a payload file (like Phonemic's stale build case)
still swaps because the diff compares payload hashes, not just versions. Editing a
manifest's app id/name/description without changing payload triggers integration repair
without re-staging files.

## Desired-vs-current diff

`integration_status` compares desired shortcuts, ARP values, declared registry values,
PATH entry, firewall rules and uninstaller hash against live state:

- No state or payload swap → every desired integration is written; shortcuts/registry
  values/firewall rules recorded in old state but no longer desired are removed.
- Installed and payload unchanged → only drifted items are rewritten (for example a
  deleted shortcut, a changed ARP value, a tampered registry value, a missing PATH entry,
  a firewall rule whose program/profile/ports/display name changed). This is how `install`
  acts as a repair command.
- Firewall ensure is transactional: a replacement rule is created under a temporary name
  first, the existing rule is removed, then the temporary rule is renamed to the stable
  name. If creation fails, the old rule is untouched.

`plan` additionally runs conflict diagnostics outside our managed state: an existing
declared shortcut pointing elsewhere, an unmanaged ARP entry with the same app name/id, a
sibling folder named like the app, and (when firewall rules are declared) port owners
outside the install root. Outside sandbox it also scans for unrelated enabled Allow rules
on the same protocol/port. These are reported in `conflicts` and `warnings` only; the
tool never modifies those foreign objects.

ARP expected values include DisplayName, DisplayVersion, Publisher, DisplayIcon,
InstallLocation, UninstallString/QuietUninstallString, InstallDate, NoModify=1,
NoRepair=1, EstimatedSize, plus URLInfoAbout/Comments when present. The generated
uninstaller path is fixed per app id, so updates overwrite it in place.

## Verification checks

Checks return `{id, status: pass|warn|fail|skip, message, details?}`; only `fail` makes
verification fail. Installed verification covers state presence, payload file existence
and SHA-256, ownership marker, PE arch/subsystem/icon group/version presence and match,
icon sizes, shortcut existence/target/AUMID/metadata/icon target, ARP key/values,
uninstaller file/hash, declared registry values, firewall rules, PATH entry, and an
informational process-state check. `--source` runs payload/hash/PE/icon checks against the
manifest sources without requiring an install. `--smoke` runs a bounded launch test in
the installed directory or in a temporary staging dir.

## Generated standalone uninstaller

`uninstaller.py` renders an ASCII PowerShell 5.1 script with a base64 JSON config embedded
(UTF-8 BOM on disk; the template contains no non-ASCII so PS 5.1 never misreads it):

1. If any recorded operation needs elevation and the process is not elevated, relaunch
   itself hidden through `Start-Process -Verb RunAs` (normal UAC prompt) and wait.
2. Stop the app: try `[exe, *quit_args]`, wait the timeout, then terminate processes
   whose executable path is under the app dir. Process paths are read through the Win32
   `OpenProcess(QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW` API (with
   `Get-Process` and a single CIM `Win32_Process` fallback), matching the CLI and seeing
   same-user elevated copies from a non-elevated script. Processes whose path is
   unreadable are only noted as warnings when their image name matches the app exe; they
   are never terminated by name. If a matching process remains after stopping, or a file
   cannot be removed while such a candidate exists, the script retries itself once
   elevated via normal UAC.
3. Run `pre_uninstall` hooks.
4. Delete the install dir only if an ownership marker exists inside `app` or `previous`,
   or the directory matches the recorded payload layout (`app`/`previous`/`.staging`
   entries and only payload files from state), or `-Repair` was passed explicitly. Files
   other than `.app-publish.json` are deleted first; markers are deleted last and restored
   if later pruning fails, so a failure leaves the directory owned and retryable. On
   failure it logs what remains and exits 1 **before** removing shortcuts/registry so
   the app remains uninstallable.
5. Remove shortcuts, ARP key, declared registry values (pruning empty named keys), PATH
   entry, firewall rules, `post_uninstall` hooks, state file; write `uninstall complete`
   and schedule its own deletion with a hidden delayed `cmd` (`ping -n 2 … & del`); log
   errors to `%LOCALAPPDATA%\app-publish\logs\uninstall-<id>.log`.

The CLI `uninstall` performs the same steps in-process with structured results, leftover
detection, `--dry-run`, `--skip-elevated`, `--repair` and optional `--purge` of declared
`data_dirs`. Its tree removal uses the same marker-last ordering (`state.remove_owned_tree`)
and auto-repairs strict recorded leftovers; a locked file returns exit 6 `files_locked`
with the marker and shell integration intact so retry works.

## Locks and concurrency

One lock file per app id under `<state>\\locks\<id>.lock` (created `O_CREAT|O_EXCL`,
JSON with pid, command, token, timestamp). If it exists, a holder whose pid is alive and
is under one hour old blocks with exit 5 `locked` and records the holder in `details`. A
dead/old holder is treated as stale and replaced. Mutating commands acquire the lock and
reload state inside it; `plan`/`status`/`verify` are read-only and lock-free.

## Elevation model

`plan`/`status`/`verify` never elevate. Elevated capabilities are determined from the
manifest (install/update) or recorded state (rollback/uninstall): machine scope, firewall
rules, HKLM registry or uninstall key, elevated hooks. Apply commands either:

- run directly when already elevated / no elevated steps;
- re-exec via `gsudo.exe` when `--elevate` is passed (argv gets hidden `--elevated` to
  avoid loops; output/exit code forwarded);
- fail before changes with exit 4 `elevation_required`;
- or with `--skip-elevated` apply per-user steps and record `pending_elevated`.

## Security boundaries

- Running processes are matched by `QueryFullProcessImageNameW` path under the install
  dir, never by image name.
- Destructive operations require markers inside directories under `programs_root\<id>`;
  uninstall refuses if state points at a different directory. Markers are removed only
  after every other file is gone and are restored on failure. A missing marker is
  auto-repaired only when the directory contains nothing but recorded payload files in
  the expected `app`/`previous`/`.staging` layout; `--repair`/`-Repair` is the explicit
  opt-in for unmarked leftovers containing extra files and still only targets the
  recorded install root.
- Registry keys/values and firewall rules are only those declared in the manifest or
  recorded in state; firewall rules pin `-Program` to the installed exe and `Profile` to
  the declared profile. The only implicit firewall action is removing `Block` rules for
  that exact exe, because those override allow rules. Rule replacement is
  create-new-then-remove-old so a failure leaves the previous rule active; foreign
  same-port rules are reported by `plan` but never touched.
- No Defender exclusions, SmartScreen/UAC bypass, certificate-root installation or hidden
  elevation. Sandbox mode never touches the real firewall.

## Known limits / tested boundaries

- Windows only. `target_unsupported` for other targets.
- Machine-scope install and real firewall application require elevation; they are
  exercised in tests only through planning/elevation refusal/`--skip-elevated`, unit
  matching, and PowerShell helper tests with mocked firewall cmdlets (including the
  transactional create-before-remove ordering and nested payload access), not an
  elevated run. The real-shell integration check (temporary app id, real Start Menu +
  HKCU ARP, standalone uninstaller) ran without those elevated capabilities.
- Code signing/SmartScreen reputation, taskbar/Start pinning, MSIX and service/driver
  installers are deliberately out of scope (see README).
- Smoke test detects visible top-level windows owned by the PID and ranks the primary
  window first (expected title match, other titled windows, helper windows such as
  `Rune Event Target`, untitled); tray-only apps that never show a window pass alive
  checks with a window warning unless `verify.smoke_window_title` requires one.

## Tests

`python -m pytest -q` runs 72 tests without touching real install locations: a session
fixture compiles two tiny C# apps with Framework `csc.exe` (a WinForms GUI app with a
named-event `--quit`, and a console CLI with `--version`), generates a multi-size icon,
and each test uses a unique `--sandbox` directory plus a hashed HKCU sandbox registry
prefix that is deleted on teardown. Process tests launch the GUI fixture and verify that
the publisher blocks, force-terminates only path-matched PIDs, or exits it through the
quit hook. Recovery tests hold a file open without delete sharing to prove the standalone
uninstaller and CLI uninstall preserve the ownership marker and succeed on retry, and
cover auto-repair/`--repair` and plan conflict diagnostics. PowerShell helper tests
exercise nested payload conversion and the transactional firewall ensure with mocked
cmdlets. A separate manual real-machine check (not part of pytest) confirmed the real
Start Menu shortcut, real HKCU uninstall entry, verification and generated uninstaller
cleanup with a temporary app id.
