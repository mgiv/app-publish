# Manifest reference (publish.toml)

`app-publish` reads TOML (`schema = 1`). By default it looks for `publish.toml` (then
`app-publish.toml`) in the current directory; use `--manifest PATH` for anything else.
Unknown keys anywhere are rejected with `manifest_unknown_key` so typos fail loudly.

## Annotated example

```toml
schema = 1

[app]
id = "mgiv.PencilBridge"                 # [A-Za-z0-9][A-Za-z0-9._-]{0,63}; dir, state, ARP key, default AUMID
name = "PencilBridge"                    # safe Windows file name; shortcut/file name
version = "0.1.0"                        # optional: derived from the launch exe's PE version if omitted
publisher = "mgiv"                       # default: name
description = "LAN drawing tablet for your PC"
homepage = ""                            # optional -> ARP URLInfoAbout
license = "MIT"                          # informational
kind = "gui"                             # gui | tray | cli
launch = "pencilbridge.exe"              # string or ["app.exe", "--flag"]; relative to app dir, must be in payload
working_dir = "{appdir}"                 # tokens allowed; default {appdir}
icon = "assets/icon.ico"                 # source-relative icon used for validation (see icon pipeline)
quit = { args = ["--quit"], timeout_secs = 8 }   # optional graceful quit hook; or omitted
# quit = ["--quit"]                      # shorthand, timeout defaults to 8 s
# data_dirs = ['{documents}\MyApp', '{appdata}\MyApp']   # kept on uninstall; removed only with --purge

[source]
root = "."                               # source dir relative to this manifest (default ".")
build = ["cargo", "build", "--release", "--locked", "--bin", "pencilbridge"]  # run only with --build

# Every payload entry installs files into the app dir. PDBs are excluded by default for
# directory/glob payloads; explicit single-file entries are copied as declared.
[[payload]]
from = "target/release/pencilbridge.exe"
to = "pencilbridge.exe"

[[payload]]
from = "assets/icon.ico"
to = "icon.ico"

# [[payload]]
# from = "dist/MyApp"                  # directory payload copies recursively
# to = "."                             # "." = install contents directly at app dir root
# exclude = ["*.log", "*.xml"]
# include_pdb = false
# sha256 = "..."                       # optional expected hash of the source file (single file)

# [[payload]]
# from = "dist/**/*.dll"               # glob payload; paths are preserved relative to the
# to = "libs"                          # non-glob base (dist/), so dist/sub/a.dll -> libs/sub/a.dll

[windows]
scope = "user"                           # user (default, no admin) | machine (elevated)
start_menu = true                        # default: true for gui/tray, false for cli
start_menu_name = "PencilBridge"         # default: app.name
desktop_shortcut = false                 # optional Desktop .lnk
startup = false                          # optional Startup-folder .lnk
aumid = "mgiv.PencilBridge"              # default: app.id
shortcut_icon = "icon.ico"               # relative to app dir; default: launch exe; must be in payload
shortcut_icon_index = 0
shortcut_args = []                       # extra args appended to any launch args in the shortcut
add_to_path = false                      # CLI tools: add the app dir to the user (or machine) PATH
console = "auto"                         # auto | hybrid | require-gui | require-console (verification policy)
arch = "x64"                             # optional: x64 | x86 | arm64; verified against the PE header

# Optional elevated firewall capability (Private-profile rule scoped to the installed exe).
[[windows.firewall]]
name = "PencilBridge-LAN-TCP-8770"       # default: <id>-<protocol>-<ports>-<direction>
display_name = "PencilBridge LAN"        # optional friendly Windows Firewall name; default: name (max 120 chars)
direction = "inbound"                    # inbound | outbound
action = "allow"                         # only "allow" is accepted
protocol = "tcp"                         # tcp | udp
ports = [8770, 8771]                     # required, 1..65535
profile = "private"                      # private | domain | public | any
description = "PencilBridge tablet server on private LANs"

# Declared HKCU registry values (per-user COM registration etc.). Removed on uninstall.
[[windows.registry]]
key = 'Software\Classes\CLSID\{7C5D2A90-2D7E-4B44-9E8A-5F4B6C3D2A10}'
value = ""                               # "" / "(Default)" = default value
data = "Phonemic Virtual Camera"
type = "string"                          # string | expand_string | dword | qword | multi_string

[[windows.registry]]
key = 'Software\Classes\CLSID\{7C5D2A90-2D7E-4B44-9E8A-5F4B6C3D2A10}\InprocServer32'
value = ""
data = "{appdir}\PhonemicFilter64.dll"
type = "string"

# Optional lifecycle hooks (run with cwd = app dir when it exists).
# [[hooks]]
# on = "post_install"                    # post_install | pre_update | pre_uninstall | post_uninstall
# run = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "scripts\finish.ps1"]
# elevated = false
# timeout_secs = 120

[verify]
# smoke_args = ["--version"]             # args for verify --smoke; default: launch args
#                                        # use ["--no-elevate"] for self-elevating GUI apps (no UAC prompt)
# expect_exit = true                     # CLI tools should exit; GUI/tray apps should stay alive
# smoke_timeout_ms = 5000                # 100..300000
# smoke_window_title = "MFTree"          # optional: require a visible window whose title contains this text
```

## [app]

| Key | Required | Notes |
|---|---|---|
| `id` | yes | Stable identity. Used for `%LOCALAPPDATA%\Programs\<id>`, state file, uninstall registry key, AUMID default and lock name. Must match `[A-Za-z0-9][A-Za-z0-9._-]{0,63}`. |
| `name` | yes | Display name and shortcut/file stem. No `<>:"/\|?*`, no trailing dot/space, max 80 chars. |
| `version` | no | If omitted, derived from the launch exe's PE `FileVersion`/fixed version. For non-PE launch targets it is required. If present and the exe is a PE with a version resource, verification **fails** when they do not match (trailing `.0` components are tolerated: `2.2.0` matches `2.2.0.0`). |
| `publisher` | no | Defaults to `name`. Shown in Apps & Features. |
| `description` | no | Shortcut description + ARP `Comments`. |
| `homepage` | no | ARP `URLInfoAbout`. |
| `license` | no | Informational. |
| `kind` | no | `gui` (default) or `tray` get a Start Menu shortcut by default and are expected to stay alive in smoke tests; `cli` has no shortcut by default and uses exit-based smoke tests. |
| `launch` | yes | Executable/launcher path relative to the app dir, optionally with arguments. Must be one of the installed payload destinations. |
| `working_dir` | no | Default `{appdir}`. Tokens allowed. Used by shortcuts and launch. |
| `icon` | no | Source-relative icon for `icon.ico_sizes` validation. Does not have to be in the payload; `windows.shortcut_icon` selects what the shortcut actually points at. |
| `quit` | no | Graceful stop command: arguments passed to the installed launch exe. List (`["--quit"]`) or table (`{ args = [...], timeout_secs = 8 }`). Without it, updating a running app fails with `app_running` unless `--force` is passed. |
| `data_dirs` | no | User data directories with tokens. Never touched by uninstall unless `--purge` is passed; purge only deletes paths strictly inside the user profile/AppData/Documents/Desktop roots (or sandbox root). |

## [source]

| Key | Notes |
|---|---|
| `root` | Directory (relative to the manifest) containing payload sources and the build command's cwd. Default `"."`. Payload `from` paths must stay inside it; `..` and absolute paths are rejected. |
| `build` | Command list run only when `--build` is passed to `install`/`update`, in `source.root`. Output is captured; failure returns exit 1 with `build_failed` and output tails. |

## [[payload]]

Each entry is a table (`from` required); a bare string is shorthand for `{ from = "..." }`.

- `from` — file, directory or glob pattern, relative to `[source] root`.
- `to` — destination relative to the app dir:
  - file: target filename; defaults to the source basename.
  - directory: target directory; defaults to the directory's basename; `"."` copies the directory **contents** to the app root.
  - glob: directory prefix; defaults to preserving paths relative to the non-glob base. Example: `from = "dist/**/*.dll"`, `to = "libs"` turns `dist/sub/a.dll` into `libs/sub/a.dll`.
  - Destinations are validated as Windows-relative paths (no `..`, no absolute paths, no reserved device names, no invalid characters). `.app-publish.json` is reserved for the ownership marker and rejected.
- `exclude` — fnmatch patterns matched against the relative path and the basename (for example `["*.log", "cache/*"]`).
- `include_pdb` — default `false`: `*.pdb` files are skipped for directory and glob payloads. Explicit single-file entries are copied regardless.
- `sha256` — optional expected source hash; mismatch fails with `payload_hash_mismatch` before anything is staged.

Duplicate destinations fail with `payload_duplicate`. Missing sources fail with
`payload_missing`. The launch target and `windows.shortcut_icon` must be installed by
some payload entry.

## [windows]

| Key | Notes |
|---|---|
| `scope` | `user` (default: `%LOCALAPPDATA%\Programs\<id>`, `%LOCALAPPDATA%\app-publish` state, current-user Start Menu/Desktop/Startup, HKCU) or `machine` (`%ProgramFiles%\<id>`, `%ProgramData%\app-publish`, all-users Start Menu/Desktop, HKLM; every step requires elevation). `--sandbox` cannot be combined with `machine`. |
| `start_menu` | Default `true` for `gui`/`tray`, `false` for `cli`. |
| `start_menu_name` | Shortcut filename without `.lnk`. Default `app.name`. |
| `desktop_shortcut` / `startup` | Optional extra shortcuts on the Desktop and in the Startup folder. |
| `aumid` | AppUserModelID written to every shortcut (via `IPropertyStore` PKEY_AppUserModel_ID). Default `app.id`. |
| `shortcut_icon` / `shortcut_icon_index` | Icon path relative to the app dir. Default: the launch exe. Must be an installed payload file. A `.ico` is checked for 16/32/48 px entries (and warned if 256 is missing). |
| `shortcut_args` | Extra arguments appended after launch arguments (Windows command-line quoting is applied). |
| `add_to_path` | Adds the app dir to HKCU/HKLM `Environment\Path` on install, removes exactly that entry on uninstall, and broadcasts `WM_SETTINGCHANGE` (skipped in sandbox). |
| `console` | PE subsystem policy: `auto` (default; warns when a GUI/tray app is console-subsystem or a CLI app is GUI-subsystem), `hybrid` (accept console subsystem without warning for GUI apps that detach their console), `require-gui`, `require-console` (fail if mismatched). |
| `arch` | If set, PE machine must match `x64`/`x86`/`arm64`. Note: .NET "AnyCPU" C# executables report `x86` unless built with `/platform:x64`. |

### [[windows.firewall]]

Allow rules only. Each rule is created with `-Program <installed exe>`,
`-Direction`, `-Protocol`, `-LocalPort`, `-Profile`, `-DisplayName` and
`-Action Allow`; it is never "any program/any port". `display_name` is the friendly name
shown in Windows Firewall (defaults to `name`, max 120 chars); `name` is the stable
identity used by plan/verify/uninstall. Before creating rules, `app-publish` removes
existing **Block** rules whose application filter points at that exact installed exe
(Windows creates those when the first-run firewall prompt is dismissed, and Block
overrides Allow). Updating an existing rule is transactional: the replacement is created
under a temporary name first, then the old rule is removed and the new one renamed, so a
creation failure leaves the previous rule active. Rule creation/removal requires
elevation; `plan` shows `needs_elevation` and the recommended `--elevate`. Removing stale
rules from the recorded state happens on update/rollback/uninstall; unrelated rules
(such as old debug-build firewall entries) are never modified, but `plan` warns about
them in `conflicts`.

### [[windows.registry]]

| Key | Notes |
|---|---|
| `hive` | `HKCU` (default) or `HKLM` (requires elevation). |
| `key` | Subkey path without the hive, backslashes. |
| `value` | Value name; `""` or `"(Default)"` = default value. |
| `type` | `string`, `expand_string`, `dword`, `qword`, `multi_string`. |
| `data` | String/list/number; strings and list entries expand tokens. |

Values are written on install/update (and repaired if they drift), verified by
`verify`, and deleted on uninstall. Keys named by entries are pruned only when they
become empty; parent keys not named in the manifest are left alone.

## [[hooks]]

| Key | Notes |
|---|---|
| `on` | `post_install` (after swap + integrations), `pre_update` (before swap, only when updating), `pre_uninstall` (after stopping the app, before files are removed), `post_uninstall` (after removal). |
| `run` | Argv list (no shell). Tokens expanded at install time. |
| `elevated` | If true, requires admin; without `--elevate` the hook is left pending/skipped. |
| `timeout_secs` | Default 120; timeout/failure raises `hook_failed` with stdout/stderr tails. |

Hooks run with cwd = the app dir when it exists (else the source root or `%TEMP%`) and
environment variables `APP_PUBLISH_ID`, `APP_PUBLISH_VERSION`, `APP_PUBLISH_APP_DIR`,
`APP_PUBLISH_STATE_DIR`. Expanded commands are stored in install state so the generated
standalone uninstaller can run `pre_uninstall`/`post_uninstall` hooks without this tool.
Hooks are executed in sandbox mode too; do not put system-wide changes in a hook you only
want sandboxed.

## [verify]

| Key | Default | Notes |
|---|---|---|
| `smoke_args` | launch args | Arguments for `verify --smoke`. Required for `kind = "cli"` (otherwise smoke is skipped with a warning check). For self-elevating GUI apps set flags such as `["--no-elevate"]` so the smoke test does not trigger a UAC prompt. |
| `expect_exit` | `false` | If true, the smoke process is expected to exit with code 0 within the timeout (CLI tools). If false, it is expected to stay alive (GUI/tray apps). |
| `smoke_timeout_ms` | `5000` | 100..300000. How long to wait for exit or a visible window. |
| `smoke_window_title` | unset | Optional text that must appear (case-insensitively) in a visible top-level window title; adds a `smoke.window_title` check that fails when missing. Useful to ignore helper windows (for example Rune's `Rune Event Target`) and assert the real main window. |

## Tokens

Available in `working_dir`, `data_dirs`, registry `data` and hook `run` arguments
(`launch`/`shortcut_args` also expand them at install time):

| Token | Value |
|---|---|
| `{appdir}` | Installed app directory (`...\Programs\<id>\app`) |
| `{exe}` | Full path to the installed launch exe |
| `{appdata}` | `%APPDATA%` |
| `{localappdata}` | `%LOCALAPPDATA%` |
| `{documents}` | User Documents folder |
| `{userprofile}` | User profile folder |
| `{programfiles}` | Program Files folder |
| `{state_dir}` | `app-publish` state root |
| `{app_id}`, `{version}`, `{name}`, `{publisher}` | Manifest values |

Unknown tokens are rejected at manifest load (`manifest_unknown_token`).

## Validation examples

| Error code | Cause |
|---|---|
| `manifest_parse_error` | Invalid TOML / not UTF-8 |
| `manifest_unknown_key` | Misspelled table/key anywhere |
| `manifest_invalid_id` / `manifest_invalid_name` | Unsafe id/name |
| `payload_missing` / `payload_missing_launch` / `payload_missing_icon` | Missing source, launch not in payload, shortcut icon not in payload |
| `payload_duplicate` / `payload_invalid_source` / `payload_reserved_name` | Colliding destinations, `..`/absolute source, reserved marker name |
| `payload_hash_mismatch` | `sha256` did not match |
| `version_required` | No `app.version` and no PE version to derive from |
