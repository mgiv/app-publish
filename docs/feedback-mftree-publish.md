# Feedback: first real publish with app-publish (MFTree)

Date: 2026-12-20
Scope: migrated MFTree (Rust + Rune single-exe GUI, previously installed by a hand-written `install.ps1`) to app-publish 0.1.0 on Windows 11, using `examples\mftree\publish.toml`.

## What was exercised

- `plan` before and after install; `verify --source`; `verify --source --smoke`.
- Old hand-written install removed with its own uninstaller, then `app-publish install`.
- `status` and `verify` after install, `verify --smoke` against the installed copy.
- `update` as an idempotent no-op; rebuilt MFTree with the treemap fixes and ran `update` again (new payload, same version) — previous version kept.
- `rollback` twice (to the previous build and back forward), verifying the installed exe hash each time.
- `app-publish uninstall` (CLI) and reinstall.
- Generated standalone uninstaller from the ARP registration, while the app was running.
- Elevated CLI scan with the installed exe to confirm the payload still reads the NTFS MFT.

Final state: MFTree 0.1.0 installed at `%LOCALAPPDATA%\Programs\mgiv.MFTree\app`, Start Menu shortcut with AUMID `mgiv.MFTree`, ARP under `HKCU\...\Uninstall\mgiv.MFTree`, `verify --smoke` 25/25 checks passing.

## What worked very well

- **Verification is the killer feature.** `verify --source` checked 10 things without touching the system (hashes, PE arch, subsystem, embedded icon sizes, FileVersion). `verify` checked 20 installed items; `--smoke` added launch/window/cleanup checks. The PE parser reported `subsystem console (hybrid console policy)` correctly for MFTree's console-subsystem/detach-console design.
- **JSON contract.** Every command emitted one clean JSON object on stdout, with structured errors, hints, stable ids, and meaningful exit codes. Easy to drive from an agent loop and to assert on.
- **Staging and state.** The marker file + `state\<id>.json` + generated standalone uninstaller + hidden state layout are clear and auditable. Install took seconds and needed no elevation.
- **Shortcut and ARP registration.** AppUserModelID, working directory, description, icon path, 12 ARP values (DisplayIcon, EstimatedSize, InstallLocation, Uninstall/Quiet strings, NoModify/NoRepair, InstallDate) were all present and verified first try. The DisplayIcon pointed at the installed .ico and the uninstaller is a self-contained PowerShell script with embedded config.
- **Update/rollback.** Rebuilt MFTree, ran `update`: it detected the changed payload even though the version string stayed `0.1.0`, staged and swapped atomically, kept the old build as `previous`, and passed 21 checks. Two rollbacks swapped back and forward cleanly with the hash checked each time. Same-version update as a no-op also worked.
- **CLI uninstall.** Clean: `complete=true`, no leftovers; install dir, shortcut, ARP key, state and uninstaller all gone, verified independently on disk and in the registry.
- **Docs and example manifest.** README, CLI.md, MANIFEST.md, RECIPES.md and `examples\mftree\publish.toml` answered nearly every question up front. Recipe 9 on migrating hand-written installs was accurate.

## Issues found

### 1. Standalone uninstaller removes the ownership marker before file removal, breaking retries and reinstalls (high)

Reproduction: installed MFTree via app-publish, launched the installed app normally (it self-elevates via UAC), then ran the registered standalone uninstaller:

```
powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%LOCALAPPDATA%\app-publish\uninstallers\mgiv.MFTree.ps1" -Quiet
```

It exited 1 and logged:

```
file removal failed: Access to the path 'mftree.exe' is denied.
```

After that failure:

- The install directory still existed with `mftree.exe` and `mftree.ico`, but `.app-publish.json` had already been deleted.
- Re-running the standalone uninstaller logged `refusing to delete unmarked directory: C:\Users\<you>\AppData\Local\Programs\mgiv.MFTree` and exited 1.
- `app-publish install` then failed with exit 1 `ownership_violation: install directory exists but is not marked as owned by app-publish`.

So a single failed uninstall (a locked exe, the most common real-world uninstall failure) leaves the app in a state neither the standalone uninstaller nor `app-publish install` can repair without manual directory deletion. We had to manually delete the directory, shortcut, ARP key, state file and uninstaller before reinstalling.

Suggestions:

- Delete the ownership marker only after the files are gone, or restore it on failure.
- Make the standalone uninstaller (and `app-publish uninstall`) idempotent/retryable from a partial state, e.g. recognize a directory that has a marker in the recorded state token even if the marker file is missing, or keep the marker until the final step.
- Add a repair path (`uninstall --force` / `--repair`) for an unmarked directory that matches the recorded install path and state.
- In the failure message, say what was left behind and how to recover instead of just exiting 1.

### 2. Standalone uninstaller cannot see or stop an elevated running app (high)

The failure above happened because the user-launched MFTree was running elevated (`mftree.exe --elevated`). The generated uninstaller's `Get-AppPids` iterates `Get-Process` and reads `$proc.Path`; from a non-elevated PowerShell that value is inaccessible for an elevated process, so it found no running app, skipped the stop step, and only failed later when deleting the locked `mftree.exe`. By contrast, the CLI's `install` preflight did detect `app_running` for that PID and listed it as a blocker alongside the ownership issue, so the CLI and generated uninstaller disagree.

Suggestions:

- Port the CLI's process detection (which handled this PID) into the generated uninstaller, or use WMI/CIM `Win32_Process` as a fallback.
- If a candidate process path is unreadable, report "MFTree may be running elevated; close it or run the uninstaller as administrator" instead of silently proceeding.
- For self-elevating apps, either document clearly that a `quit` hook is effectively required (MFTree currently has none, so the ARP uninstaller cannot ask it to close), or have the generated uninstaller offer an elevated cleanup path when file deletion gets access denied.

### 3. `plan` does not flag conflicts from an existing hand-written install (medium)

Before migration, the machine had the old hand-written MFTree at `%LOCALAPPDATA%\Programs\MFTree`, its shortcut at `%APPDATA%\Microsoft\Windows\Start Menu\Programs\MFTree.lnk`, and ARP key `HKCU\...\Uninstall\MFTree`. Running:

```
app-publish plan --manifest examples\mftree\publish.toml --json
```

returned `installed: false`, `applicable: true`, `blockers: []`, and planned `shortcut.write:start_menu` for that exact existing `MFTree.lnk` path. Because the manifest's install root (`Programs\mgiv.MFTree`) did not exist yet, the ownership guard never triggered. Installing without manually removing the old copy first would have overwritten the old shortcut while leaving the old folder and old `Uninstall\MFTree` ARP entry orphaned.

Recipe 9 documents the manual cleanup, but `plan` should catch this: check whether a declared shortcut path already exists with a different target/metadata and report a blocker or warning with the old target; optionally warn about nearby ARP entries whose DisplayName matches the app name or whose UninstallString points at a different directory.

### 4. Example manifest needs `smoke_args` for a self-elevating GUI app (medium)

`examples\mftree\publish.toml` shipped without `smoke_args`. MFTree's normal launch immediately relaunches itself elevated via a UAC prompt, so a smoke test launching the default command would trigger UAC and could not be answered by the automated run. I added:

```toml
[verify]
smoke_args = ["--no-elevate"]
smoke_timeout_ms = 6000
```

With that, both `verify --source --smoke` and installed `verify --smoke` worked, launching the unelevated directory-walk fallback and cleanly killing the process it started. Suggest updating the MFTree example (and mentioning this in RECIPES sections 1/7) so the out-of-the-box example passes.

Also, window detection reported both `'MFTree' [RuneWindow]` and `'Rune Event Target' [Rune Thread Event Target]` as visible windows. The latter is Rune's internal event-target window, not the user's main window. Consider reporting only the primary non-helper top-level window (or sorting the main titled window first), and optionally allowing a manifest field such as `smoke_window_title = "MFTree"` to assert the expected window.

### 5. Minor: no-op `update` puts an informational message in `warnings` (low)

Running `app-publish update` on an already-current install returned `ok: true`, `changed: false`, and `warnings: ["already installed and current; nothing to do"]`. That message is informational, not a warning; consumers that treat non-empty `warnings` as a problem will flag a healthy install. Prefer `info`/`message` or `noop: true`, with `warnings: []`.

### 6. Minor: `verify-staging` directory is left behind (low)

After `verify --source` / `--smoke`, `%LOCALAPPDATA%\app-publish\verify-staging` remains as an empty directory. The staged payload itself was removed correctly (no leftover files), but consider pruning the empty parent directory.

## Smaller notes

- `app-publish status` and `plan` are excellent for agents; `status` showing `files_ok`, `marker`, `shortcuts`, `arp`, `running` and `uninstaller` in one object saved several manual checks.
- The generated standalone uninstaller logging to `%LOCALAPPDATA%\app-publish\logs\uninstall-<id>.log` was very helpful for diagnosing the failure.
- The installed ARP `UninstallString` and `QuietUninstallString` both point at the generated uninstaller script; that worked for the CLI path. Testing the standalone script directly is worthwhile because it follows a different code path than `app-publish uninstall`.
- The manifest field names and example structure were intuitive enough that the MFTree manifest worked unchanged apart from `smoke_args`.

## Overall

The framework delivers on the goals from the earlier feedback doc: declarative manifest, safe per-user install, real shell identity, rich verification, staged updates, rollback and clean CLI uninstall — all with structured JSON. The main gaps are around failure recovery: the standalone uninstaller's ordering of marker removal and its inability to cope with elevated/locked processes can leave the app unowned and blocked from reinstall; fixing those and adding migration conflict detection in `plan` would make the lifecycle robust in exactly the messy cases agents hit on real machines.
