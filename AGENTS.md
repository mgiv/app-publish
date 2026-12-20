# AGENTS.md

Guidance for agents working on app-publish.

## What this is

Agent-oriented Windows app publishing lifecycle tool: `publish.toml` manifest -> `plan` /
`install` / `update` / `status` / `verify` / `rollback` / `uninstall` / `icon` CLI with
stable JSON, sandboxed testing and safety checks. See `README.md` and `docs/`.

## Commands

```powershell
cd path\to\app-publish
python -m pip install -e .
python -m pytest -q            # 72 tests, isolated --sandbox + hashed HKCU sandbox keys
app-publish plan --manifest examples\mftree\publish.toml --sandbox .tmp\sb --json
```

Requires Python 3.12 (3.11+), Windows, PowerShell 5.1, Pillow for `icon build` and for
the test fixtures (Framework `csc.exe` compiles the tiny demo apps).

## Rules

- Every destructive file or registry operation must stay inside the app's install root /
  recorded state and respect the `.app-publish.json` ownership marker; never match
  processes by name.
- Keep CLI output single-JSON on stdout when `--json` is set; human text goes to stdout
  and errors/hints to stderr. Do not print from library helpers.
- Tests must use `--sandbox` and never modify the user's real Start Menu, real ARP keys,
  or the currently installed MFTree / PencilBridge / Phonemic copies. Close any fixture
  process you start.
- Real workspace apps already installed by old scripts lack our marker; `install` must
  refuse them with `ownership_violation` instead of overwriting.
- Update `README.md` / `docs/*.md` (`MANIFEST`, `CLI`, `RECIPES`, `DESIGN`) when behaviour
  or flags change. Keep Windows path examples honest.
- Platform-specific code stays in the Windows modules (`win_shell`, `win_registry`,
  `processes`, `pe`); `engine`/`planning` should fail clearly on unsupported targets.
