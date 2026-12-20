# CLI reference

```
app-publish [--version] COMMAND [options]
```

Every manifest command accepts:

| Option | Notes |
|---|---|
| `--manifest PATH, -m PATH` | Manifest path; default `./publish.toml` then `./app-publish.toml` |
| `--json` | Emit exactly one JSON object on stdout; human text otherwise |
| `--sandbox DIR` | Redirect all file roots under `DIR` and HKCU writes under `HKCU\Software\app-publish-sandbox\s<hash>`; real Start Menu, uninstall registry and firewall are not touched |

## Output contract

- `--json` writes one JSON object to stdout. Errors are JSON too:
  `{"schema":1,"tool":"app-publish","tool_version":"0.1.0","command":"install","ok":false,"exit_code":4,"error":{"code":"elevation_required","message":"...","details":{},"hints":[]}}`.
- `ok` is true only when the command completed successfully (verification is part of
  install/update/rollback success).
- Human mode writes a short summary to stdout; errors go to stderr. Set
  `APP_PUBLISH_DEBUG=1` to dump error details on stderr.
- Exit codes: `0` OK, `1` error, `2` usage/manifest, `3` verification/preflight,
  `4` elevation required, `5` locked, `6` app running / file locked.

### Common JSON fields

- `app`: `{id, name, publisher, kind, version/target_version, ...}`.
- `environment`: `{target, scope, sandbox, programs_root, state_root, start_menu, registry_hive, registry_sandbox, is_admin}`.
- `verification` (where present): `{ok, summary:{ok, counts:{pass,warn,fail,skip}}, checks:[{id, status, message, details?}], smoke}`.
- `steps`: ordered execution records `{id, status: done|skipped|failed, detail?}`.

## plan

`app-publish plan [--manifest PATH] [--json] [--sandbox DIR]`

Read-only desired-vs-current comparison. Never writes or elevates.

Result: `installed`, `installed_version`, `target_version`, `changed`, `applicable` (no
blockers), `actions` (`{id, kind, title, elevation: user|elevated, details}`),
`blockers` (`{code, message, exit_code, details, hints}`), `needs_elevation`,
`elevation_reasons`, `running_processes`, `diffs` (payload added/changed/removed, intact
files, shortcut writes/removals, ARP, registry, PATH, firewall, uninstaller), `conflicts`,
`warnings`.

`conflicts` lists existing things outside the managed install root that would be replaced,
orphaned or blocked if you install now. Each entry has `kind`, `message` and kind-specific
fields, and the same messages are appended to `warnings` (they are warnings, not blockers):

| `kind` | Detected when | Fields |
|---|---|---|
| `shortcut` | Fresh install and a declared shortcut path already exists with a different target/metadata (for example an old hand-written shortcut) | `path`, `existing_target`, `expected_target`, `mismatches` |
| `arp` | An unmanaged Apps & Features entry has `DisplayName` equal to the app name or id | `key`, `display_name`, `uninstall_string`, `install_location` |
| `directory` | A sibling directory under the programs root is named like the app name or id (possibly an older manual install) | `path` |
| `port` | A TCP listener/UDP endpoint on a declared firewall rule port is owned by a process outside the install root (for example an old debug build still running) | `protocol`, `port`, `pid`, `exe` |
| `firewall` | Non-sandbox only: an enabled Allow firewall rule for the same port(s) exists under a different name and is not managed by app-publish (it is left untouched) | `name`, `display_name`, `program`, `protocol`, `ports` |

## install / update

`app-publish install|update [--dry-run] [--build] [--force] [--force-reinstall] [--quit-timeout SECS] [--elevate] [--skip-elevated] [--no-verify] [--launch]`

`update` is the same idempotent apply as `install` (the name documents intent). When
the installed files, versions and integrations already match, the command is a no-op:
`changed=false`, `noop=true`, `message="already installed and current; nothing to do"`,
`steps=[]`, and `warnings` contains only real plan warnings (never the no-op message); it
may still run verification.

Flow: preflight (manifest/payload/ownership/blockers/elevation) → per-app lock → running
process check → stage+hash → preflight PE/icon checks on the staged tree → `pre_update`
hooks → atomic directory swap (old version becomes `previous`) → state save → shortcuts,
uninstaller, ARP, declared registry, PATH, firewall → `post_install` hooks → state save →
verification.

- `--dry-run`: returns the plan shape (`dry_run: true`), changes nothing, never re-execs elevated.
- `--build`: runs `[source] build` first; failure returns `build_failed` with output tails.
- `--force`: allow terminating processes inside `install dir` when no quit hook is declared/successful. Processes outside the install dir with the same name are never touched.
- `--force-reinstall`: stage and swap even when payload/version look unchanged.
- `--quit-timeout SECS`: override graceful quit wait.
- `--elevate`: if the plan needs elevation and the process is not elevated, re-executes itself elevated via `gsudo.exe` (normal UAC prompt) and forwards output/exit code. Without gsudo: exit 4 `gsudo_missing`.
- `--skip-elevated`: applies user-level steps and leaves elevated steps in `pending_elevated` + `warnings`; verification marks sandbox firewall checks as `skip`.
- `--no-verify`: skip post-install verification.
- `--launch`: start the installed app after success; result adds `launched: {pid, command}`.

Result adds: `changed`, `dry_run`, `version`, `previous_version`, `install_dir`,
`app_dir`, `shortcuts`, `uninstaller`, `arp_key`, `steps`, `warnings`,
`pending_elevated`, `verification`, `build` (if `--build`), `launched` (if `--launch`).
If post-install verification fails, `ok=false`, `exit_code=3`, `error.code="verification_failed"`
with `error.details.failed` listing check ids.

If a shell/integration step fails after files or earlier integrations were already
applied, the structured error is marked `error.details.partial=true` and includes
`applied` (completed step ids), `steps` (full step list so far) and `state_saved`
(whether install state was persisted), with a hint to re-run `install`/`update` to
reconcile the remaining steps without re-staging unchanged files.

## status

`app-publish status [--manifest PATH] [--json] [--sandbox DIR]`

Read-only, works without elevation. Tells whether the app is installed and reconciles
state with live system:

- `version`, `source_version`, `update_available`, `install_dir`, `app_dir`, `installed_at`, `updated_at`
- `files`: `{ok, total, missing, size_mismatch, marker}`
- `running_processes`: PIDs matched by executable path under the install dir
- `shortcuts`: per shortcut `{path, kind, exists, ok, mismatches}`
- `arp`: `{exists, key, ok, mismatches}`
- `registry`: `{ok, mismatches}` for declared HKCU/HKLM values
- `firewall`: `{rules, ok, mismatches|error}` or `{rules, status:"not_checked_sandbox"}`
- `path`: `{entry, present}` for CLI PATH entries
- `previous_version`, `previous_available` (rollback), `pending_elevated`
- `lock`: holder info when another run holds the per-app lock, else `null`
- `uninstaller` path

## verify

`app-publish verify [--source] [--smoke] [--manifest PATH] [--json] [--sandbox DIR]`

Installed scope (default): checks that the app recorded in state is currently healthy.
Source scope (`--source`): verifies the manifest payload without installing anything
(files/hashes, PE resources/version, icon health). With `--smoke` the source is copied to
a temporary staging dir under `state_root\verify-staging`, launched there, and the
staging dir (and its empty `verify-staging` parent) is always removed.

Checks (ids):

| Area | Check ids |
|---|---|
| State/files | `state.present`, `files.present`, `files.hashes`, `marker.ownership`, `previous.marker` |
| PE / version | `pe.binary` (skip for non-PE), `pe.arch`, `pe.arch_matches` (if `windows.arch`), `pe.subsystem`, `pe.icon_group`, `pe.version_present`, `pe.version_matches` |
| Icons | `icon.ico_sizes` (source `icon`), `icon.shortcut_file` (installed `.ico` health) |
| Shortcuts | `shortcut.<kind>.exists`, `.target`, `.aumid`, `.metadata` (args/workdir/description/icon), `.icon_file`; `shortcuts.declared` when none |
| Apps & Features | `arp.key`, `arp.values`, `uninstaller.file` |
| Declared registry | `registry.values` |
| Firewall | `firewall.rules` (skip in sandbox; fails on mismatch/query error) |
| PATH | `path.entry` |
| Process | `process.state` (informational: running PIDs) |
| Smoke | `smoke.launch`, `smoke.exit` or `smoke.alive`, `smoke.window` (warn if no visible window for GUI/tray), `smoke.window_title` (when `verify.smoke_window_title` is set), `smoke.cleanup`; `smoke.skipped` for CLI without `smoke_args` |

Result: `ok`, `exit_code` (0 or 3), `subcommand`, `scope`, `app`, `environment`,
`checks`, `summary`, `smoke`, `warnings`, plus `error` (`verification_failed`) when any
check fails. Warnings do not fail verification.

Smoke test behavior: launches `[installed exe, smoke_args...]` in the app/work dir with
no console window; waits for exit (`expect_exit=true` → success only on code 0) or stays
alive (`expect_exit=false`) while polling for a visible top-level window. Cleanup sends
the declared quit hook, waits, and terminates only the exact PID it started if needed;
`cleaned_up` is verified before reporting pass.

Visible windows are ordered with the app's primary window first: a window whose title
matches `verify.smoke_window_title` ranks first, then other titled windows, then helper
windows such as `Rune Event Target`, then untitled windows. The smoke object reports
`windows` (sorted, first 5), `primary_window`, `expected_window_title` and
`window_title_matched`; when `smoke_window_title` is configured, a missing match fails
the `smoke.window_title` check. Self-elevating GUI apps should set `smoke_args` to a
non-elevating flag (for example `["--no-elevate"]`) so smoke does not trigger UAC.

## rollback

`app-publish rollback [--dry-run] [--force] [--quit-timeout SECS] [--elevate] [--skip-elevated] [--no-verify]`

Requires `previous` to exist. Stops the current app (same quit/force rules), swaps
`app` and `previous`, restores the previous snapshot's shortcuts, uninstaller, ARP,
registry, PATH and firewall rules, then verifies. The version rolled away from becomes
the new `previous`, so a second rollback rolls forward again. Without a previous version:
exit 1 `no_previous_version`.

## uninstall

`app-publish uninstall [--dry-run] [--force] [--quit-timeout SECS] [--purge] [--repair] [--keep-config] [--elevate] [--skip-elevated]`

Order: stop app → `pre_uninstall` hooks → remove install dir (requires ownership marker;
on file-lock failure stops and leaves shell integration intact) → remove shortcuts →
remove ARP key → delete declared registry values and prune empty named keys → remove PATH
entry → remove firewall rules → `post_uninstall` hooks → purge data dirs only with
`--purge` → remove generated uninstaller and state file → leftover detection.

Ownership and recovery: files are removed first and `.app-publish.json` markers are
deleted last, so a locked file leaves the marker in place (the failed uninstall returns
exit 6 `files_locked` with `details.marker_preserved`, `details.remaining` and hints;
shortcuts/ARP/state stay intact) and the same command can simply be retried. If the
marker is missing but the directory contains only the payload files recorded in state
(and `app`/`previous`/`.staging` entries), uninstall repairs it automatically
(`ownership.repair` step + warning). `--repair` explicitly allows removing an unmarked
directory at the recorded install path even when extra files are present; without it the
command fails with `ownership_violation` and `details.repairable`.

The generated standalone uninstaller (registered as ARP `UninstallString`) applies the
same marker ordering and auto-repair rules, detects running processes by executable path
via the Win32 API with a CIM `Win32_Process` fallback (so elevated copies are seen from a
non-elevated run), and logs to `state_root\logs\uninstall-<id>.log`. If the app is still
running and cannot be stopped, or a file cannot be removed after an elevated process was
detected, it retries itself once elevated via a normal UAC prompt; if that fails it exits
1 with the marker, state and log intact for a retry. It accepts `-Quiet` (no console
window, as used in ARP) and `-Repair` (explicit unmarked-directory repair).

Result: `installed=false`, `changed`, `complete` (no leftovers and no pending elevated
steps), `removed` (`files, shortcuts, arp, registry_values, firewall_rules, path_entry,
data_dirs, uninstaller, state`), `preserved: {data_dirs}`, `pending_elevated`,
`leftovers`, `steps`, `warnings`. Not installed is an idempotent `ok=true, changed=false`.
`--keep-config` is accepted as an explicit synonym for the default preservation.
`--purge` only deletes declared `data_dirs` that resolve strictly inside the user
profile / AppData / Documents / Desktop roots (or sandbox root); others are skipped with a
warning.

## icon build / inspect

```
app-publish icon build --from icon.png --out icon.ico [--sizes 16,20,24,32,40,48,64,128,256] [--json]
app-publish icon inspect icon.ico [--json]
```

`build` converts any Pillow-readable image (non-square is centered on a transparent
square), writes 32-bit DIB entries with AND masks for sizes ≤128 px and a PNG frame for
256 px, then reports the resulting sizes. Requires Pillow. `inspect` is read-only and
exits 3 when the file is missing/invalid or lacks 16/32/48 px entries.

## Elevation

`plan`, `status` and `verify` never require elevation (non-sandbox firewall read queries
may fail if NetSecurity blocks them; they are reported as check failures).

`install`/`update`/`rollback`/`uninstall` need elevation only when the manifest/state
uses an elevated capability: `windows.scope = "machine"`, firewall rules, HKLM registry
entries, elevated hooks, or an HKLM uninstall registration. In that case:

1. `plan` reports `needs_elevation: true` and `elevation_reasons`; elevated actions carry
   `elevation: "elevated"`.
2. `install --elevate` (etc.) re-execs through `gsudo.exe` with `--elevated` appended and a
   normal UAC prompt, then runs the same command elevated.
3. Without `--elevate`, apply commands exit 4 `elevation_required` before making changes.
4. With `--skip-elevated`, user-level steps run and elevated steps are listed in
   `pending_elevated` and warnings; run again with `--elevate` to finish them.

## Sandbox

`--sandbox DIR` is intended for tests and previews. It sets `LOCALAPPDATA`/`APPDATA`/
user profile/Documents/Desktop/Programs/state roots under `DIR` and redirects HKCU writes
(ARP, declared registry, PATH, Environment) under a hashed `Software\app-publish-sandbox`
prefix. Shortcut files are written under the sandbox profile, so they do not appear in
the real Start Menu. Firewall rules are never created or queried in sandbox; they show
as pending/skip. Hooks still execute; avoid system-wide hooks when using sandbox.
