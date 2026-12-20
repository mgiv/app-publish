# Recipes by app type

Each recipe maps to a runnable example in `examples/`. The common contract is always:
an explicit release payload (never "copy the build tree"), a launch path inside that
payload, and a declared version/icon story the verifier can check.

## 1. Single native GUI exe (Rust + Rune, MFTree)

Example: `examples/mftree/publish.toml`.

- Build with `[source] build = ["cargo", "build", "--release", "--locked", "--bin", "mftree"]`
  and use `--build` when you want the publisher to run it.
- Payload only the release exe plus the `.ico` the shortcut points at. Never copy
  `target/` (debug artefacts, incremental caches and PDBs stay out).
- Embed icon + version in the exe from `build.rs` and verify them with
  `app-publish verify --source` before installing.
- Rune apps that use a console subsystem but detach the console for GUI launches
  (MFTree) should set `console = "hybrid"` so verification accepts the subsystem
  without the console-subsystem warning. Pure GUI builds pass `console = "auto"`.
- `icon = "assets/mftree.ico"` validates the source icon has 16/32/48/256 entries;
  `windows.shortcut_icon = "mftree.ico"` points the shortcut at the installed copy.
- Self-elevating GUI apps (MFTree relaunches itself with UAC to read the NTFS MFT) must
  set `[verify] smoke_args = ["--no-elevate"]` (or an equivalent headless/unelevated
  flag) so `verify --smoke` and `verify --source --smoke` never trigger a UAC prompt, and
  `smoke_window_title = "MFTree"` to assert the real main window instead of helper windows
  such as `Rune Event Target` (the smoke output lists windows primary-first).

```powershell
app-publish plan    --manifest examples\mftree\publish.toml --json
app-publish verify  --source --manifest examples\mftree\publish.toml --json
app-publish install --manifest examples\mftree\publish.toml --json
```

## 2. Tray app with LAN server and firewall (Rust + Rune, PencilBridge)

Example: `examples/pencilbridge/publish.toml`.

- GUI subsystem build (`windows_subsystem = "windows"`) passes `console = "auto"`.
- **Quit hook is the important gap.** PencilBridge's tray Quit is UI-only today. Once the
  app accepts a CLI/IPC quit (`--quit`) or an IPC endpoint, declare
  `quit = { args = ["--quit"], timeout_secs = 8 }`. Without it, updating while the app is
  running fails with exit 6 `app_running` and leaves the old version untouched; the
  publisher will not kill by process name. Closing the window hides to tray, so
  `CloseMainWindow`-style approaches are not used either.
- Declare LAN allow rules in `[[windows.firewall]]` with `profile = "private"`, the exact
  ports and an optional friendly `display_name` (shown in Windows Firewall; the stable
  `name` stays the rule identity used by plan/verify/uninstall). The installed exe path
  is fixed (`...\Programs\<id>\app\pencilbridge.exe`), so rules survive updates. On every
  ensure, existing **Block** rules for that exact exe (created when the first-run prompt
  was dismissed) are removed first. Replacing an existing rule is transactional: the new
  rule is created under a temporary name before the old one is removed and renamed, so a
  creation failure never leaves the app unfiltered.
- Firewall is elevated: `plan` reports `needs_elevation: true`; use
  `app-publish install --elevate` (gsudo/UAC), or `--skip-elevated` to install the
  per-user part now and finish firewall later. Uninstall removes only the recorded rules.
  Unrelated/stale same-port firewall rules (for example old debug-build entries targeting
  `target\debug\pencilbridge.exe`) and an old copy still listening on the port are reported
  in `plan` `conflicts`/`warnings` but never modified.
- Updating while the tray app is running still exits 6 `app_running` without a `--quit`
  hook; add the hook to the app when possible, or use `--force` knowingly (it terminates
  only PIDs under the install root).

## 3. .NET / Avalonia folder app + sidecar DLL + per-user COM (Phonemic)

Example: `examples/phonemic/publish.toml`.

- Payload the published folder with `to = "."`; `*.pdb` is excluded automatically.
  Include `dashboard/dist/Phonemic` after `dotnet publish` (self-contained win-x64).
- Version: Phonemic's PE `FileVersion` is `2.2.0.0` while the server constant is `2.2.0`.
  `versions_match` tolerates trailing `.0` so declared `2.2.0` passes; a real mismatch
  (for example assembly still `1.0.0.0`) fails `pe.version_matches` during preflight and
  verification. Fix the assembly version or the manifest.
- **DirectShow virtual-camera registration** is declared as HKCU registry values
  (filter CLSID, `InprocServer32` default + `ThreadingModel`, configuration CLSID, and
  the `VideoInputCategory\Instance\{clsid}` entry). It mirrors
  `Server/VirtualCameraRegistry.cs` and uses `{appdir}` tokens. app-publish writes,
  verifies and prunes these keys per-user (no admin). Phonemic also self-registers while
  running; having the same values declared makes verification meaningful while stopped.
  If you do not want the publisher touching them, drop the `[[windows.registry]]` tables
  and let the app manage them.
- **User data** (`Documents\Phonemic`, `AppData\Phonemic`) is listed in `data_dirs` and is
  preserved by uninstall unless `--purge` is passed.
- **Certificate creation** (the per-user pairing cert) is app-specific and not a generic
  manifest primitive. Use a `[[hooks]]` `post_install` command that calls your idempotent
  script; `pre_uninstall`/`post_uninstall` hooks are recorded in state and executed by the
  generated standalone uninstaller too. `elevated = false` for per-user certificate
  stores; elevated hooks follow `--elevate`/`--skip-elevated`.
- **No-install check**: `app-publish verify --source --manifest …` validates the dist
  folder (PE version/icon/subsystem) without touching the installed app. Add `--smoke`
  to launch the staged copy and confirm its window appears, then clean up.
- Phonemic also lacks a `--quit` argument; quitting is tray-only today. Add one to get
  clean unforced updates (the same recommendation as PencilBridge).

## 4. Electron / Tauri unpacked folders

Example: `examples/electron/publish.toml`.

- Payload `dist/win-unpacked` (electron-builder `--dir`) or the Tauri release folder,
  `to = "."`, excluding `*.pdb`, logs and optionally `LICENSES.chromium.html`.
- Place a multi-size `icon.ico` in the payload if the exe's embedded icon is the default
  Electron/Tauri icon; set `windows.shortcut_icon = "icon.ico"`. The exe itself does not
  have to embed your icon for the shortcut to look right; `pe.icon_group` only warns.
- Set a stable `aumid` (e.g. `com.example.myapp`) so taskbar grouping/notifications are
  consistent with the shortcut identity.
- Electron's main exe is GUI-subsystem. Smoke timeout of 8–10 s is typical.
- MSIX/NSIS distribution builds are out of scope; this publishes the unpacked app for
  the current user (or machine with elevation).

## 5. PyInstaller / CLI tools

Examples: `examples/python-pyinstaller/publish.toml`, `examples/cli/publish.toml`.

- `kind = "cli"`, `start_menu = false` (default for cli), `add_to_path = true` to add
  `...\app` to the user PATH. Uninstall removes exactly that PATH entry.
- One-folder PyInstaller output: `from = "dist/MyTool"`, `to = "."`, includes
  `_internal\` recursively; hashes cover every file.
- Smoke test for CLIs uses `[verify] smoke_args = ["--version"]` and
  `expect_exit = true`. Without `smoke_args` a CLI smoke test is skipped with a warning
  check rather than hanging on interactive input.
- Install a single console exe (Rust/Go/C++) the same way; `console = "require-console"`
  catches accidentally GUI-subsystem builds.

## 6. Icon pipeline

```powershell
app-publish icon build --from assets\icon-256.png --out assets\app.ico --json
app-publish icon build --from assets\icon-512.png --out assets\app.ico --sizes 16,20,24,32,40,48,64,128,256 --json
app-publish icon inspect assets\app.ico --json
```

- Output layout: 16–128 px as 32-bit bottom-up DIB frames with AND masks; 256 px as a
  PNG-compressed frame. This is what Explorer, the taskbar and PE resources expect.
  `inspect`/`verify` fail an `.ico` that contains only 256 px or misses 16/32/48.
- Embedding per stack:
  - **Rust/Rune:** compile an `.rc` with `rc.exe` from Windows Kits in `build.rs` and pass
    `cargo:rustc-link-arg-bin=<bin>=<file>.res`. `rc.exe` is not on PATH by default; look
    under `%ProgramFiles(x86)%\Windows Kits\10\bin\<version>\x64\rc.exe`. Rune's
    `set_app_icon_resource(1)` must match the `.rc` resource id; for runtime window icons
    keep small entries ≤128 px. A runtime PNG fallback (`set_app_icon`) needs Rune's
    `png` feature. Version strings come from a `VERSIONINFO` block or Cargo metadata.
  - **.NET:** `<ApplicationIcon>` plus `<Version>`/`<FileVersion>`/`<Product>` so PE
    metadata matches the manifest. Build with `-r win-x64 --self-contained` as usual.
  - **Tauri:** `tauri icon` generates icons; bundle config controls the embedded exe
    icon. Put the generated `.ico` in the payload for the shortcut if needed.
  - **Electron:** electron-builder `win.icon` (or `rcedit` for the exe); include `.ico` in
    the payload as `windows.shortcut_icon`.
  - **PyInstaller:** `--icon app.ico`; also set version info (`--version-file`) if you
    want `pe.version` checks to pass.
- Verification checks: source icon sizes (`icon.ico_sizes`), installed shortcut icon
  sizes (`icon.shortcut_file`), embedded icon group sizes (`pe.icon_group` — warning only,
  because a shortcut may use an installed `.ico`), and PE `FileVersion` consistency.

## 7. Console subsystem, hybrid launches and quit hooks

- **GUI-subsystem exe** (`windows_subsystem = "windows"` / `/target:winexe`): no console
  window from a shortcut, but CLI/headless flags print nothing. Verification passes for
  `gui`/`tray`.
- **Console-subsystem exe** used as a GUI app: launching from a shortcut flashes a
  console window. The usual hybrid recipe is: keep the console subsystem, call
  `FreeConsole()` early for interactive GUI launches, but keep the console attached for
  CLI/headless/tooling flags. Every tooling flag must be classified correctly (Rune's
  `--no-elevate`/`--elevated` must count as GUI launches or an extra console leaks).
  Declare `console = "hybrid"` to accept this pattern without the warning.
- **Self-elevation in the app** (relaunching itself with `runas` for raw volume access,
  falling back when UAC is declined) is an app concern. Shortcuts and CLI/tooling
  invocations should not trigger it.
- **Quit hook:** `quit = ["--quit"]` (or `{ args = [...], timeout_secs = N }`) is called
  as `<installed exe> --quit` with cwd = app dir. The publisher waits up to the timeout
  for processes under the install dir to exit, then fails with `app_running` (exit 6)
  unless `--force` is given. `--force` terminates only PIDs whose executable path is under
  that app's install dir, never other copies of the same exe name. For tray apps whose
  window close only hides them, implement `--quit` (or a named IPC event) in the app.
  This is effectively required for self-elevating apps too: a non-elevated update or
  standalone uninstaller cannot gracefully send `--quit` to an elevated instance, so it
  either asks for UAC (standalone uninstaller retries elevated) or refuses with `app_running`.
- Smoke cleanup uses the same quit hook; without one it terminates the exact PID it
  started. Self-elevating GUI apps need `[verify] smoke_args` (for example
  `["--no-elevate"]`) so smoke runs the unelevated path without a UAC prompt, and can use
  `smoke_window_title` to assert the expected main window title.

## 8. Elevation

- Use `plan` (never elevated) to see `needs_elevation`/`elevation_reasons` and which
  actions are `[elevated]`.
- `install --elevate` / `update --elevate` / `rollback --elevate` / `uninstall --elevate`
  re-exec through `gsudo.exe` with a normal UAC prompt. If gsudo is not on PATH the
  command fails with `gsudo_missing` (run from an elevated shell instead).
- `--skip-elevated` applies all per-user work and records elevated steps in
  `pending_elevated`; a later run repairs them.
- Elevated capabilities: machine scope, firewall rules, HKLM registry values, elevated
  hooks, HKLM uninstall registration.
- Never disable SmartScreen/Defender or install trusted-root certificates from this tool.

## 9. Migrating an existing hand-written install

Old `install.ps1` / `install-start-menu.ps1` installs (MFTree, PencilBridge, Phonemic
here) did not write `.app-publish.json` markers. `plan`/`install` against those folders
stop with exit 1 `ownership_violation` rather than overwriting a directory the tool does
not own. `plan` also reports migration conflicts in `conflicts`/`warnings` before you
install: an existing shortcut at a declared path with a different target, an unmanaged
Apps & Features entry with the same DisplayName, a sibling folder named like the app, an
old copy listening on a declared port, and (outside sandbox) stale same-port firewall
rules. These are warnings, not blockers, so remove the old pieces first:

1. Remove the old copy with its own uninstaller (for MFTree: Settings > Apps > MFTree or
   the generated `uninstall.ps1`; for shortcut-only scripts: delete the `.lnk` and folder).
2. Or give the manifest a new `app.id` (fresh install root and shortcuts) if you want
   both side by side while testing.
3. Or preview in `--sandbox DIR` first, then do the real install.

If an uninstall or update fails on a locked or elevated executable, the ownership marker
is now deleted last and restored on failure, so the operation is retryable. The standalone
ARP uninstaller detects elevated copies by executable path (Win32 API + CIM fallback),
retries itself elevated once when needed, and logs to `state_root\logs\uninstall-<id>.log`.
If a marker is missing but the directory contains only the recorded payload files,
uninstall repairs the leftover automatically; if extra files exist, `app-publish uninstall
--repair` (or the standalone uninstaller with `-Repair`) removes the recorded directory
explicitly.

## 10. Other platforms

The Windows backend is implemented; `--target` values other than Windows return
`target_unsupported`. Where an adapter would go:

- **Linux (recipe, not implemented):** copy payload to `~/.local/lib/<id>`, write
  `~/.local/share/applications/<id>.desktop` (`Exec`, `Icon`, `Terminal=false`),
  install icons under `~/.local/share/icons/hicolor/<size>/apps/<id>.png`, add a
  `~/.local/bin` launcher for CLIs, run `update-desktop-database` /
  `gtk-update-icon-cache`; uninstall reverses those files and state. Running-app stop is
  SIGTERM (or a declared quit hook) with a timeout.
- **macOS (out of scope for now):** `.app` bundles, `Info.plist`, codesign/notarization,
  Launch Services registration and quarantine attributes are a separate bundle/signing
  model; do not emulate it by copying files and a shortcut.
