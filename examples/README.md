# Examples

Each folder is a `publish.toml` for a different app shape. Copy and edit one, or run
`app-publish plan --manifest examples/<name>/publish.toml` with `--sandbox DIR` to
preview without touching an installed app.

| Example | App shape | What it demonstrates |
|---|---|---|
| `mftree/` | single Rust + Rune GUI exe | one-file payload, embedded multi-size icon, Start Menu, AUMID, hybrid console policy, `smoke_args = ["--no-elevate"]` + `smoke_window_title`, cargo build |
| `pencilbridge/` | Rust + Rune window/tray app | folder-free exe + icon, Private-profile firewall rules with friendly `display_name` for a LAN server (elevated step), tray quit-hook note |
| `phonemic/` | .NET/Avalonia tray app, folder payload, sidecar DLL | recursive folder payload with PDBs excluded, per-user DirectShow COM registry entries, preserved user data dirs, optional firewall, tray quit-hook note |
| `electron/` | Electron/Tauri-style unpacked folder | whole folder payload, .ico shortcut icon from the app folder, long launch timeout |
| `python-pyinstaller/` | PyInstaller one-folder CLI | CLI kind, no shortcut, PATH entry, `--version` smoke test that is expected to exit |
| `cli/` | single native console exe | minimal CLI manifest |

## Paths

The workspace app examples (`mftree`, `pencilbridge`, `phonemic`) point `[source] root`
at their real project folders relative to the manifest, so they can be planned directly
from this repository. The generic examples (`electron`, `python-pyinstaller`, `cli`)
assume the manifest sits in the project root.

**Existing installs:** these three apps were originally installed by their hand-rolled
`install.ps1` / `install-start-menu.ps1` scripts, which do not write app-publish's
marker file. app-publish refuses to overwrite a directory it does not own (exit 1,
`ownership_violation`). `plan` warns about old shortcuts, ARP entries, sibling folders,
port owners and stale firewall rules in `conflicts`. Uninstall the old script-based copy
first, or test with `--sandbox <dir>`.
