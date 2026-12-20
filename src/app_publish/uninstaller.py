"""Generate a standalone, hidden, self-deleting PowerShell uninstaller for Apps & Features."""

from __future__ import annotations

from pathlib import Path

from .errors import AppPublishError
from .util import b64_json

_UNINSTALLER_TEMPLATE = r'''param([switch]$Quiet, [switch]$Repair, [switch]$ElevatedRetry)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$B64 = '__PAYLOAD_B64__'
$cfg = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($B64)) | ConvertFrom-Json

$logDir = [string]$cfg.log_dir
$script:ElevatedExitCode = 1
$script:StillRunning = @()
$script:UnreadableCandidates = @()
$script:CimLoaded = $false
$script:CimPaths = @{}
$script:CimNames = @{}

function Write-Log([string]$msg) {
    try {
        if (-not (Test-Path -LiteralPath $logDir)) { $null = New-Item -ItemType Directory -Force -Path $logDir }
        $line = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss') + ' ' + $msg
        Add-Content -LiteralPath (Join-Path $logDir ('uninstall-' + [string]$cfg.id + '.log')) -Value $line -Encoding UTF8
    } catch { }
}
function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal -ArgumentList $id
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if ($cfg.needs_elevation -and -not (Test-Admin) -and -not $ElevatedRetry) {
    $argList = @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File', ('"' + $PSCommandPath + '"'), '-ElevatedRetry')
    if ($Quiet) { $argList += '-Quiet' }
    if ($Repair) { $argList += '-Repair' }
    try {
        $p = Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -Verb RunAs -Wait -PassThru
        exit $p.ExitCode
    } catch {
        Write-Log ('elevation failed: ' + $_.Exception.Message)
        exit 1
    }
}

if (-not ('AppPublishUninstallNative' -as [type])) {
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class AppPublishUninstallNative {
    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    public static extern bool QueryFullProcessImageName(IntPtr handle, uint flags, StringBuilder buffer, ref uint size);
    [DllImport("kernel32.dll")]
    public static extern bool CloseHandle(IntPtr handle);
    public static string GetPath(int pid) {
        IntPtr h = OpenProcess(0x1000, false, pid);
        if (h == IntPtr.Zero) return null;
        try {
            uint size = 32768;
            StringBuilder sb = new StringBuilder((int)size);
            if (!QueryFullProcessImageName(h, 0, sb, ref size)) return null;
            return sb.ToString();
        } finally {
            CloseHandle(h);
        }
    }
}
'@
}

function Load-CimProcesses {
    if ($script:CimLoaded) { return }
    $script:CimLoaded = $true
    try {
        foreach ($cp in @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)) {
            $cpid = [int]$cp.ProcessId
            $script:CimNames[$cpid] = [string]$cp.Name
            if ($cp.ExecutablePath) { $script:CimPaths[$cpid] = [string]$cp.ExecutablePath }
        }
    } catch { }
}
function Get-ProcessPathSafe($proc) {
    $pidValue = [int]$proc.Id
    try {
        $p = [AppPublishUninstallNative]::GetPath($pidValue)
        if ($p) { return $p }
    } catch { }
    try {
        $p = [string]$proc.Path
        if ($p) { return $p }
    } catch { }
    Load-CimProcesses
    if ($script:CimPaths.ContainsKey($pidValue)) { return [string]$script:CimPaths[$pidValue] }
    return $null
}
function Get-AppPids {
    $dir = [IO.Path]::GetFullPath([string]$cfg.app_dir)
    $prefix = $dir.TrimEnd('\') + '\'
    $found = @()
    $unreadable = @()
    $exeLeaf = [IO.Path]::GetFileName([string]$cfg.exe_path)
    $exeStem = [IO.Path]::GetFileNameWithoutExtension($exeLeaf)
    foreach ($proc in @(Get-Process -ErrorAction SilentlyContinue)) {
        $pidValue = [int]$proc.Id
        $path = Get-ProcessPathSafe $proc
        if ($path) {
            try {
                $full = [IO.Path]::GetFullPath($path)
                if ($full -ieq $dir -or $full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
                    $found += [pscustomobject]@{ Id = $pidValue; Name = [string]$proc.ProcessName; Path = $full }
                }
            } catch { }
        } else {
            $name = ''
            try { $name = [string]$proc.ProcessName } catch { }
            $cimName = ''
            if ($script:CimNames.ContainsKey($pidValue)) { $cimName = [string]$script:CimNames[$pidValue] }
            if ($name -ieq $exeStem -or $name -ieq $exeLeaf -or $cimName -ieq $exeLeaf) {
                $unreadable += $pidValue
            }
        }
    }
    $script:UnreadableCandidates = $unreadable
    return $found
}
function Stop-App {
    $running = @(Get-AppPids)
    if ($running.Count -eq 0) { return }
    $exe = [string]$cfg.exe_path
    $quitArgs = @($cfg.quit_args)
    if ((Test-Path -LiteralPath $exe) -and $quitArgs.Count -gt 0) {
        try {
            $argText = ($quitArgs | ForEach-Object { '"' + [string]$_ + '"' }) -join ' '
            $null = Start-Process -FilePath $exe -ArgumentList $argText -WorkingDirectory ([string]$cfg.app_dir) -WindowStyle Hidden -ErrorAction SilentlyContinue
        } catch { }
        $deadline = (Get-Date).AddSeconds([double]$cfg.quit_timeout_secs)
        while ((Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 200
            if (@(Get-AppPids).Count -eq 0) { return }
        }
    }
    foreach ($proc in @(Get-AppPids)) {
        try { Stop-Process -Id $proc.Id -Force -ErrorAction Stop }
        catch { Write-Log ('could not stop PID ' + $proc.Id + ': ' + $_.Exception.Message) }
    }
    Start-Sleep -Milliseconds 300
    $left = @(Get-AppPids)
    if ($left.Count -gt 0) {
        $script:StillRunning = $left
        Write-Log ('app still running after stop attempt: PID ' + (($left | ForEach-Object { $_.Id }) -join ', ') + ' (it may be running elevated)')
    }
}
function Start-ElevatedRetry {
    if ((Test-Admin) -or $ElevatedRetry) { return $false }
    $argList = @('-NoProfile','-ExecutionPolicy','Bypass','-WindowStyle','Hidden','-File', ('"' + $PSCommandPath + '"'), '-ElevatedRetry')
    if ($Quiet) { $argList += '-Quiet' }
    if ($Repair) { $argList += '-Repair' }
    try {
        Write-Log ('requesting elevation (UAC) to finish uninstall of ' + [string]$cfg.name)
        $p = Start-Process -FilePath 'powershell.exe' -ArgumentList $argList -Verb RunAs -Wait -PassThru
        $script:ElevatedExitCode = [int]$p.ExitCode
        Write-Log ('elevated retry exited with code ' + $script:ElevatedExitCode)
        return $true
    } catch {
        Write-Log ('elevation failed or was cancelled: ' + $_.Exception.Message)
        return $false
    }
}
function Test-RepairableDir([string]$dir) {
    try {
        $allowedTop = @('app', 'previous', '.staging')
        foreach ($e in @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)) {
            if ($e.PSIsContainer -and ($allowedTop -contains $e.Name.ToLowerInvariant())) { continue }
            return $false
        }
        if (-not ((Test-Path -LiteralPath (Join-Path $dir 'app')) -or (Test-Path -LiteralPath (Join-Path $dir 'previous')))) { return $false }
        $known = @{}
        foreach ($rel in @($cfg.payload_files)) { $known[([string]$rel).ToLowerInvariant()] = $true }
        foreach ($sub in @('app', 'previous')) {
            $base = Join-Path $dir $sub
            if (-not (Test-Path -LiteralPath $base)) { continue }
            if (-not (Test-Path -LiteralPath $base -PathType Container)) { return $false }
            foreach ($f in @(Get-ChildItem -LiteralPath $base -Recurse -Force -ErrorAction Stop)) {
                if ($f.PSIsContainer) { continue }
                if ($f.Name -ieq '.app-publish.json') { continue }
                $rel = $f.FullName.Substring($base.Length + 1).Replace('\', '/').ToLowerInvariant()
                if (-not $known.ContainsKey($rel)) { return $false }
            }
        }
        return $true
    } catch { return $false }
}
function Restore-Markers($markers) {
    foreach ($m in @($markers.Keys)) {
        try {
            $raw = $markers[$m]
            if ($raw -and $raw.Length -gt 0 -and -not (Test-Path -LiteralPath $m)) {
                $parent = Split-Path -Parent $m
                if (-not (Test-Path -LiteralPath $parent)) { $null = New-Item -ItemType Directory -Force -Path $parent }
                [IO.File]::WriteAllBytes($m, $raw)
            }
        } catch { }
    }
}
function Remove-OwnedInstallDir([string]$dir) {
    $markerName = '.app-publish.json'
    $entries = @(Get-ChildItem -LiteralPath $dir -Recurse -Force -ErrorAction Stop)
    $markers = @{}
    foreach ($item in @($entries | Where-Object { -not $_.PSIsContainer -and $_.Name -ieq $markerName })) {
        try { $markers[$item.FullName] = [IO.File]::ReadAllBytes($item.FullName) } catch { $markers[$item.FullName] = $null }
    }
    $errors = @()
    foreach ($item in @($entries | Where-Object { -not $_.PSIsContainer -and $_.Name -ine $markerName })) {
        try {
            try { [IO.File]::SetAttributes($item.FullName, [IO.FileAttributes]::Normal) } catch { }
            Remove-Item -LiteralPath $item.FullName -Force -ErrorAction Stop
        } catch {
            $errors += ([string]$item.FullName + ': ' + $_.Exception.Message)
        }
    }
    if ($errors.Count -gt 0) {
        # Markers were never touched, so the directory stays owned and retryable.
        throw ($errors -join '; ')
    }
    foreach ($m in @($markers.Keys)) {
        try {
            if (Test-Path -LiteralPath $m) { Remove-Item -LiteralPath $m -Force -ErrorAction Stop }
        } catch {
            Restore-Markers $markers
            throw ('could not remove ownership marker: ' + $_.Exception.Message)
        }
    }
    foreach ($item in @($entries | Where-Object { $_.PSIsContainer } | Sort-Object { $_.FullName.Length } -Descending)) {
        try {
            if (Test-Path -LiteralPath $item.FullName) { Remove-Item -LiteralPath $item.FullName -Force -Recurse -ErrorAction Stop }
        } catch {
            $errors += ([string]$item.FullName + ': ' + $_.Exception.Message)
        }
    }
    try {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Force -Recurse -ErrorAction Stop }
    } catch {
        $errors += ([string]$dir + ': ' + $_.Exception.Message)
    }
    if ($errors.Count -gt 0) {
        Restore-Markers $markers
        throw ($errors -join '; ')
    }
}
function Invoke-Hooks($hooks) {
    foreach ($h in @($hooks)) {
        $cmd = @($h.run)
        if ($cmd.Count -eq 0) { continue }
        try {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = [string]$cmd[0]
            $argText = ''
            if ($cmd.Count -gt 1) {
                foreach ($a in @($cmd[1..($cmd.Count - 1)])) {
                    $s = [string]$a
                    if ($s -match '[\s"]') { $argText += '"' + ($s -replace '"', '\"') + '" ' } else { $argText += $s + ' ' }
                }
            }
            $psi.Arguments = $argText
            $wd = [string]$cfg.app_dir
            if (-not (Test-Path -LiteralPath $wd)) { $wd = [string]$env:TEMP }
            $psi.WorkingDirectory = $wd
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $p = [System.Diagnostics.Process]::Start($psi)
            if (-not $p.WaitForExit([int]([double]$h.timeout_secs * 1000))) { try { $p.Kill() } catch { } }
            if ($p.ExitCode -ne 0) { Write-Log ('hook exit ' + $p.ExitCode + ': ' + [string]$cmd[0]) }
        } catch { Write-Log ('hook failed: ' + $_.Exception.Message) }
    }
}
$script:Hives = @{ HKCU = [Microsoft.Win32.Registry]::CurrentUser; HKLM = [Microsoft.Win32.Registry]::LocalMachine }
function Remove-RegistryEntries($entries) {
    $targets = @()
    $keys = @()
    foreach ($e in @($entries)) {
        $root = $script:Hives[[string]$e.hive]
        if (-not $root) { continue }
        $k = [string]$e.key
        $targets += @{ Hive = [string]$e.hive; Root = $root; Key = $k; Value = [string]$e.value }
        if ($keys -notcontains $k) { $keys += $k }
    }
    foreach ($t in $targets) {
        try {
            $sub = $t.Root.OpenSubKey($t.Key, $true)
            if ($sub) {
                try { $sub.DeleteValue($t.Value, $false) } catch { }
                $sub.Close()
            }
        } catch { Write-Log ('registry delete value failed: ' + $t.Key) }
    }
    $sorted = @($keys)
    for ($i = 0; $i -lt $sorted.Count; $i++) {
        for ($j = $i + 1; $j -lt $sorted.Count; $j++) {
            if ($sorted[$j].Length -gt $sorted[$i].Length) { $tmp = $sorted[$i]; $sorted[$i] = $sorted[$j]; $sorted[$j] = $tmp }
        }
    }
    foreach ($k in $sorted) {
        $root = $null
        foreach ($t in $targets) { if ($t.Key -eq $k) { $root = $t.Root; break } }
        if (-not $root) { continue }
        try {
            $sub = $root.OpenSubKey($k, $true)
            if ($sub) {
                $empty = ($sub.SubKeyCount -eq 0 -and $sub.ValueCount -eq 0)
                $sub.Close()
                if ($empty) { $root.DeleteSubKey($k, $false) }
            }
        } catch { }
    }
}
function Remove-PathEntry {
    if (-not $cfg.path_entry) { return }
    $root = $script:Hives[[string]$cfg.environment_key.hive]
    $keyPath = [string]$cfg.environment_key.key
    $entry = ([string]$cfg.path_entry).TrimEnd('\')
    try {
        $k = $root.OpenSubKey($keyPath, $true)
        if (-not $k) { return }
        $current = [string]$k.GetValue('Path', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        $parts = @()
        foreach ($part in $current.Split(';')) {
            $t = $part.Trim()
            if (-not $t) { continue }
            if ($t.TrimEnd('\') -ieq $entry) { continue }
            $parts += $part
        }
        $kind = [Microsoft.Win32.RegistryValueKind]::ExpandString
        try {
            $existingKind = $k.GetValueKind('Path')
            if ($existingKind -eq [Microsoft.Win32.RegistryValueKind]::String -or $existingKind -eq [Microsoft.Win32.RegistryValueKind]::ExpandString) { $kind = $existingKind }
        } catch { }
        $k.SetValue('Path', ($parts -join ';'), $kind)
        $k.Close()
        try {
            Add-Type -Namespace AppPublishUninstall -Name Native -MemberDefinition '[DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr SendMessageTimeout(IntPtr hWnd, uint Msg, UIntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out UIntPtr lpdwResult);' -ErrorAction SilentlyContinue | Out-Null
            $result = [UIntPtr]::Zero
            [AppPublishUninstall.Native]::SendMessageTimeout([IntPtr]0xffff, 0x001A, [UIntPtr]::Zero, 'Environment', 2, 5000, [ref]$result) | Out-Null
        } catch { }
    } catch { Write-Log ('PATH cleanup failed: ' + $_.Exception.Message) }
}
$failed = $false
try {
    Stop-App
    if (@($script:StillRunning).Count -gt 0 -and -not (Test-Admin)) {
        if (Start-ElevatedRetry) { exit $script:ElevatedExitCode }
        Write-Log ('uninstall incomplete: ' + [string]$cfg.name + ' is still running and could not be stopped; it may be running elevated. Close it or run this uninstaller as administrator, then retry.')
        $failed = $true
    }
    if (-not $failed) {
        if (@($script:UnreadableCandidates).Count -gt 0) {
            Write-Log ('note: process(es) with unreadable path matching the app image name: PID ' + (($script:UnreadableCandidates) -join ', ') + '; they may be running elevated')
        }
        Invoke-Hooks $cfg.pre_uninstall_hooks
        $installDir = [IO.Path]::GetFullPath([string]$cfg.install_dir)
        if (Test-Path -LiteralPath $installDir) {
            $hasMarker = $false
            foreach ($cand in @((Join-Path $installDir 'app\.app-publish.json'), (Join-Path $installDir 'previous\.app-publish.json'))) {
                if (Test-Path -LiteralPath $cand) { $hasMarker = $true }
            }
            $owned = $hasMarker
            if (-not $owned) {
                if (Test-RepairableDir $installDir) {
                    Write-Log ('install directory is unmarked but matches recorded files; repairing leftover: ' + $installDir)
                    $owned = $true
                } elseif ($Repair) {
                    Write-Log ('-Repair: removing unmarked install directory: ' + $installDir)
                    $owned = $true
                } else {
                    Write-Log ('refusing to delete unmarked directory: ' + $installDir + ' (run with -Repair only if this is a failed-uninstall leftover)')
                    $failed = $true
                }
            }
            if ($owned) {
                try {
                    Remove-OwnedInstallDir $installDir
                } catch {
                    $emsg = $_.Exception.Message
                    Write-Log ('file removal failed: ' + $emsg)
                    if (-not (Test-Admin)) {
                        $maybeOurs = (@($script:StillRunning).Count -gt 0) -or (@($script:UnreadableCandidates).Count -gt 0)
                        if ($maybeOurs -and -not $ElevatedRetry) {
                            if (Start-ElevatedRetry) { exit $script:ElevatedExitCode }
                        }
                    }
                    Write-Log ('uninstall incomplete: could not remove ' + $installDir + '. ' + [string]$cfg.name + ' may still be running (possibly elevated) or files are in use. Close the app or run this uninstaller as administrator, then retry. Ownership marker was preserved when present; the recorded state is intact.')
                    $failed = $true
                }
            }
        }
    }
    if (-not $failed) {
        foreach ($sc in @($cfg.shortcuts)) {
            $p = [string]$sc
            if (Test-Path -LiteralPath $p) { try { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue } catch { } }
        }
        $uk = $cfg.uninstall_key
        $root = $script:Hives[[string]$uk.hive]
        if ($root) { try { $root.DeleteSubKeyTree([string]$uk.key, $false) } catch { } }
        Remove-RegistryEntries $cfg.registry
        Remove-PathEntry
        foreach ($n in @($cfg.firewall_rules)) {
            try { Get-NetFirewallRule -Name ([string]$n) -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue } catch { }
        }
        Invoke-Hooks $cfg.post_uninstall_hooks
        if ($cfg.state_file -and (Test-Path -LiteralPath ([string]$cfg.state_file))) {
            try { Remove-Item -LiteralPath ([string]$cfg.state_file) -Force -ErrorAction SilentlyContinue } catch { }
        }
        Write-Log 'uninstall complete'
        try {
            $un = [string]$cfg.uninstaller_path
            if (Test-Path -LiteralPath $un) {
                $cmd = 'ping -n 2 127.0.0.1 >nul & del /f /q "' + $PSCommandPath + '"'
                $null = Start-Process -FilePath 'cmd.exe' -ArgumentList '/c', $cmd -WindowStyle Hidden -ErrorAction SilentlyContinue
            }
        } catch { }
    }
} catch {
    Write-Log ('uninstall failed: ' + $_.Exception.Message)
    $failed = $true
}
if ($failed) { exit 1 }
exit 0'''


def build_uninstaller_config(app: dict, state: dict, env) -> dict:
    """Collect the values the standalone script needs (it cannot import this package)."""
    payload = state["payload"]
    app_root = Path(state["install"]["dir"])
    app_dir = Path(state["install"]["app_dir"])
    exe = app_dir / payload["launch"][0]
    un_key = state["shell"]["uninstall_key"]
    registry = []
    for entry in state.get("registry", []):
        registry.append({"hive": entry["hive"], "key": entry["full_key"], "value": entry["value"]})
    firewall_names = [rule["name"] for rule in state.get("firewall", {}).get("rules", [])]
    env_key = state.get("path", {}) or {}
    env_hive = env_key.get("hive") or env.environment_key()[0]
    env_key_path = env_key.get("key") or env.environment_key()[1]
    hooks = state.get("hooks", {})
    pre_hooks = [{"run": list(h["run"]), "timeout_secs": h.get("timeout_secs", 120)} for h in hooks.get("pre_uninstall", [])]
    post_hooks = [{"run": list(h["run"]), "timeout_secs": h.get("timeout_secs", 120)} for h in hooks.get("post_uninstall", [])]
    payload_files: set[str] = set()
    for source in (state, state.get("previous") or {}):
        if isinstance(source, dict):
            for f in source.get("payload", {}).get("files", []):
                if isinstance(f, dict) and f.get("path"):
                    payload_files.add(str(f["path"]).replace("\\", "/"))
    needs_elevation = bool(
        firewall_names
        or un_key.get("hive") == "HKLM"
        or any(e["hive"] == "HKLM" for e in registry)
        or env_hive == "HKLM"
        or any(h.get("elevated") for h in hooks.get("pre_uninstall", []) + hooks.get("post_uninstall", []))
    )
    return {
        "id": app["id"],
        "name": app["name"],
        "version": app["version"],
        "install_dir": str(app_root),
        "app_dir": str(app_dir),
        "exe_path": str(exe),
        "quit_args": list(state.get("quit", {}).get("args") or []),
        "quit_timeout_secs": float(state.get("quit", {}).get("timeout_secs") or 8),
        "shortcuts": [s["path"] for s in state["shell"].get("shortcuts", [])],
        "uninstall_key": {"hive": un_key["hive"], "key": un_key["key"]},
        "registry": registry,
        "firewall_rules": firewall_names,
        "path_entry": state.get("path", {}).get("entry") if state.get("path") else None,
        "environment_key": {"hive": env_hive, "key": env_key_path},
        "pre_uninstall_hooks": pre_hooks,
        "post_uninstall_hooks": post_hooks,
        "state_file": state.get("state_file"),
        "uninstaller_path": state["shell"].get("uninstaller"),
        "log_dir": env.logs_dir.as_posix(),
        "payload_files": sorted(payload_files),
        "needs_elevation": needs_elevation,
    }


def render_uninstaller(state: dict, env, app: dict | None = None) -> str:
    app_dict = app or state["app"]
    cfg = build_uninstaller_config(app_dict, state, env)
    b64 = b64_json(cfg)
    if not b64.isascii():
        raise AppPublishError("uninstaller payload must be ASCII base64", code="uninstaller_error")
    script = _UNINSTALLER_TEMPLATE.replace("__PAYLOAD_B64__", b64)
    # Template itself must stay ASCII; PowerShell 5.1 misreads BOM-less UTF-8 as ANSI.
    script.encode("ascii")
    return script


def write_uninstaller(state: dict, env, app: dict | None = None) -> Path:
    path = Path(state["shell"]["uninstaller"])
    path.parent.mkdir(parents=True, exist_ok=True)
    script = render_uninstaller(state, env, app)
    tmp = path.with_name(f".{path.name}.{__import__('os').getpid()}.tmp")
    tmp.write_text(script, encoding="utf-8-sig", newline="\r\n")
    __import__("os").replace(tmp, path)
    return path


def uninstaller_commands(path: Path) -> tuple[str, str]:
    base = f'powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{path}"'
    return base, base + " -Quiet"
