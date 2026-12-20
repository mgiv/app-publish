"""Windows shell integration bridge: shortcuts, AppUserModelID, firewall rules via PowerShell.

Only Windows PowerShell 5.1 is required (no extra modules). All payloads cross the
boundary as base64-encoded UTF-8 JSON; results return as one JSON line.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

from .errors import AppPublishError
from .util import b64_json

CREATE_NO_WINDOW = 0x08000000

_HELPER = r'''param(
    [Parameter(Mandatory=$true)][string]$Op,
    [string]$PayloadB64 = ''
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public static class AppPublishShell {
    [DllImport("shell32.dll")]
    public static extern void SHChangeNotify(int eventId, uint flags, IntPtr item1, IntPtr item2);

    [ComImport, Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IPropertyStore {
        void GetCount(out uint cProps);
        void GetAt(uint iProp, out PROPERTYKEY pkey);
        void GetValue(ref PROPERTYKEY key, out PROPVARIANT pv);
        void SetValue(ref PROPERTYKEY key, ref PROPVARIANT pv);
        void Commit();
    }
    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct PROPERTYKEY { public Guid fmtid; public uint pid; }
    [StructLayout(LayoutKind.Sequential)]
    private struct PROPVARIANT {
        public ushort vt; public ushort r1; public ushort r2; public ushort r3;
        public IntPtr p; public IntPtr p2;
    }
    [DllImport("shell32.dll", CharSet = CharSet.Unicode, PreserveSig = false)]
    private static extern void SHGetPropertyStoreFromParsingName(string pszPath, IntPtr pbc, int flags, ref Guid riid, out IPropertyStore store);
    [DllImport("ole32.dll")]
    private static extern int PropVariantClear(ref PROPVARIANT pvar);

    private static readonly Guid IID_IPropertyStore = new Guid("886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99");
    private static readonly Guid FMTID_AppUserModel = new Guid("9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3");

    public static void SetAumid(string path, string aumid) {
        Guid iid = IID_IPropertyStore;
        IPropertyStore store;
        SHGetPropertyStoreFromParsingName(path, IntPtr.Zero, 2, ref iid, out store);
        PROPERTYKEY key = new PROPERTYKEY();
        key.fmtid = FMTID_AppUserModel;
        key.pid = 5;
        PROPVARIANT pv = new PROPVARIANT();
        pv.vt = 31;
        pv.p = Marshal.StringToCoTaskMemUni(aumid);
        try {
            store.SetValue(ref key, ref pv);
            store.Commit();
        } finally {
            Marshal.FreeCoTaskMem(pv.p);
        }
    }

    public static string GetAumid(string path) {
        Guid iid = IID_IPropertyStore;
        IPropertyStore store;
        SHGetPropertyStoreFromParsingName(path, IntPtr.Zero, 0, ref iid, out store);
        PROPERTYKEY key = new PROPERTYKEY();
        key.fmtid = FMTID_AppUserModel;
        key.pid = 5;
        PROPVARIANT pv = new PROPVARIANT();
        store.GetValue(ref key, out pv);
        try {
            if (pv.vt == 31 && pv.p != IntPtr.Zero) return Marshal.PtrToStringUni(pv.p);
            return null;
        } finally {
            PropVariantClear(ref pv);
        }
    }

    public static void Notify() { SHChangeNotify(0x08000000, 0, IntPtr.Zero, IntPtr.Zero); }
}
'@

function Emit($obj) {
    $json = $obj | ConvertTo-Json -Depth 10 -Compress
    [Console]::Out.WriteLine($json)
}

function ConvertTo-AppPublishValue($value) {
    if ($null -eq $value) { return $null }
    if ($value -is [System.Management.Automation.PSCustomObject]) {
        $h = @{}
        foreach ($prop in $value.PSObject.Properties) {
            $h[$prop.Name] = ConvertTo-AppPublishValue $prop.Value
        }
        return $h
    }
    if ($value -is [System.Collections.IEnumerable] -and -not ($value -is [string]) -and -not ($value -is [byte[]])) {
        $arr = @()
        foreach ($item in $value) { $arr += ,(ConvertTo-AppPublishValue $item) }
        return ,$arr
    }
    return $value
}

function Get-Payload {
    # Convert nested JSON objects to hashtables so both $p['key'] and $p.key work
    # at every depth (PSCustomObject only supports property access, not indexing).
    $p = @{}
    if ($PayloadB64) {
        $raw = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($PayloadB64))
        if ($raw) {
            $obj = $raw | ConvertFrom-Json
            $converted = ConvertTo-AppPublishValue $obj
            if ($converted -is [System.Collections.IDictionary]) {
                foreach ($k in @($converted.Keys)) { $p[[string]$k] = $converted[$k] }
            }
        }
    }
    return $p
}

function Write-Shortcut($p) {
    $path = [string]$p['path']
    $dir = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $dir)) { $null = New-Item -ItemType Directory -Force -Path $dir }
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force }
    $sh = New-Object -ComObject WScript.Shell
    $sc = $sh.CreateShortcut($path)
    $sc.TargetPath = [string]$p['target']
    if ($p['arguments']) { $sc.Arguments = [string]$p['arguments'] }
    if ($p['working_dir']) { $sc.WorkingDirectory = [string]$p['working_dir'] }
    if ($p['description']) { $sc.Description = [string]$p['description'] }
    if ($p['icon_location']) { $sc.IconLocation = [string]$p['icon_location'] }
    $style = 1
    if ($null -ne $p['window_style']) { $style = [int]$p['window_style'] }
    $sc.WindowStyle = $style
    $sc.Save()
    if ($p['aumid']) { [AppPublishShell]::SetAumid($path, [string]$p['aumid']) }
    return $path
}

function Read-Shortcut($p) {
    $path = [string]$p['path']
    if (-not (Test-Path -LiteralPath $path)) {
        return @{ exists = $false; path = $path }
    }
    $sh = New-Object -ComObject WScript.Shell
    $sc = $sh.CreateShortcut($path)
    $aumid = $null
    try { $aumid = [AppPublishShell]::GetAumid($path) } catch { }
    return @{
        exists = $true
        path = $path
        target = [string]$sc.TargetPath
        arguments = [string]$sc.Arguments
        working_directory = [string]$sc.WorkingDirectory
        description = [string]$sc.Description
        icon_location = [string]$sc.IconLocation
        window_style = [int]$sc.WindowStyle
        aumid = $aumid
    }
}

function Convert-Profile([string]$raw) {
    $parts = @()
    foreach ($part in $raw.ToLowerInvariant().Split(',')) {
        switch ($part.Trim()) {
            'private' { $parts += 'Private' }
            'domain'  { $parts += 'Domain' }
            'public'  { $parts += 'Public' }
            'any'     { $parts += 'Any' }
        }
    }
    return ($parts -join ',')
}

function Ensure-Firewall($p) {
    $exe = [IO.Path]::GetFullPath([string]$p['exe_path'])
    $removed = @()
    $filters = @(Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue | Where-Object {
        $_.Program -and ([IO.Path]::GetFullPath([string]$_.Program) -ieq $exe)
    })
    foreach ($f in $filters) {
        $rule = $f | Get-NetFirewallRule -ErrorAction SilentlyContinue
        if ($rule -and ([string]$rule.Action -eq 'Block')) {
            Remove-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue
            $removed += [string]$rule.Name
        }
    }
    $created = @()
    $allRuleNames = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name })
    foreach ($r in @($p['rules'])) {
        # Nested values are converted to hashtables, so both $r.name and $r['name'] work.
        $name = [string]$r.name
        $tempPrefix = $name + '.ap-tmp-'
        foreach ($existingName in @($allRuleNames | Where-Object { $_.StartsWith($tempPrefix, [StringComparison]::OrdinalIgnoreCase) })) {
            Remove-NetFirewallRule -Name $existingName -ErrorAction SilentlyContinue
        }
        $dir = 'Inbound'
        if ([string]$r.direction -eq 'outbound') { $dir = 'Outbound' }
        $proto = ([string]$r.protocol).ToUpperInvariant()
        # New-NetFirewallRule -LocalPort takes a string array (or a single
        # range/keyword), not one comma-joined string.
        $ports = @($r.ports | ForEach-Object { [string]$_ })
        $profile = Convert-Profile ([string]$r.profile)
        $display = [string]$r.display_name
        if (-not $display) { $display = $name }
        if ($display.Length -gt 120) { $display = $display.Substring(0, 120) }
        $desc = [string]$r.description
        if (-not $desc) { $desc = $name }
        if ($desc.Length -gt 200) { $desc = $desc.Substring(0, 200) }
        $params = @{
            DisplayName = $display
            Description = $desc
            Direction = $dir
            Action = 'Allow'
            Protocol = $proto
            LocalPort = $ports
            Program = $exe
            Profile = $profile
            Enabled = 'True'
        }
        $existing = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
        if ($existing) {
            # Transactional replacement: create the replacement under a temporary
            # name first, remove the old rule, then rename. A create failure leaves
            # the previous rule untouched (the app never loses its filtering).
            $tempName = $tempPrefix + [Guid]::NewGuid().ToString('N').Substring(0, 8)
            try {
                $null = New-NetFirewallRule -Name $tempName @params -ErrorAction Stop
            } catch {
                throw ('could not create replacement firewall rule for ' + $name + ': ' + $_.Exception.Message + ' (existing rule left unchanged)')
            }
            try {
                Remove-NetFirewallRule -Name $name -ErrorAction Stop
            } catch {
                Remove-NetFirewallRule -Name $tempName -ErrorAction SilentlyContinue
                throw ('could not remove existing firewall rule ' + $name + ': ' + $_.Exception.Message + ' (existing rule left unchanged)')
            }
            try {
                Rename-NetFirewallRule -Name $tempName -NewName $name -ErrorAction Stop
            } catch {
                throw ('replacement firewall rule is active as ' + $tempName + ' but could not be renamed to ' + $name + ': ' + $_.Exception.Message)
            }
        } else {
            $null = New-NetFirewallRule -Name $name @params -ErrorAction Stop
        }
        $created += $name
    }
    return @{ exe_path = $exe; removed_block_rules = $removed; created = $created }
}

function Query-Firewall($p) {
    $out = @()
    foreach ($n in @($p['names'])) {
        $name = [string]$n
        $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
        if (-not $rule) { $out += @{ name = $name; exists = $false }; continue }
        $pf = @($rule | Get-NetFirewallPortFilter)
        $af = @($rule | Get-NetFirewallApplicationFilter)
        $protocol = ''
        $localPort = ''
        if ($pf.Count -gt 0 -and $pf[0]) {
            $protocol = [string]$pf[0].Protocol
            # A multi-port rule exposes LocalPort as an array; format it as a
            # comma-separated list for the Python mismatch check.
            $localPort = (@($pf[0].LocalPort) -join ',')
        }
        $program = ''
        if ($af.Count -gt 0 -and $af[0]) { $program = [string]$af[0].Program }
        $out += @{
            name = $name
            exists = $true
            display_name = [string]$rule.DisplayName
            enabled = [string]$rule.Enabled
            direction = [string]$rule.Direction
            action = [string]$rule.Action
            profile = [string]$rule.Profile
            protocol = $protocol
            local_port = $localPort
            program = $program
        }
    }
    return @{ rules = $out }
}

function Scan-Firewall($p) {
    $wanted = @{}
    foreach ($q in @($p['queries'])) {
        $pr = ([string]$q.protocol).ToLowerInvariant()
        foreach ($port in @($q.ports)) {
            $wanted[$pr + ':' + [string]$port] = $true
        }
    }
    if ($wanted.Count -eq 0) { return @{ rules = @() } }
    $out = @()
    $seen = @{}
    $filters = @(Get-NetFirewallPortFilter -ErrorAction SilentlyContinue | Where-Object {
        $pr = ([string]$_.Protocol).ToLowerInvariant()
        if ($pr -ne 'tcp' -and $pr -ne 'udp') { return $false }
        foreach ($item in @($_.LocalPort)) {
            foreach ($part in ([string]$item).Split(',')) {
                if ($wanted.ContainsKey($pr + ':' + $part.Trim())) { return $true }
            }
        }
        return $false
    })
    foreach ($pf in $filters) {
        $rule = $pf | Get-NetFirewallRule -ErrorAction SilentlyContinue
        if (-not $rule) { continue }
        $ruleName = [string]$rule.Name
        if ($seen.ContainsKey($ruleName)) { continue }
        if ([string]$rule.Action -ne 'Allow') { continue }
        $seen[$ruleName] = $true
        $af = @($rule | Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue)
        $program = ''
        if ($af.Count -gt 0 -and $af[0]) { $program = [string]$af[0].Program }
        $matchedPorts = @()
        foreach ($item in @($pf.LocalPort)) {
            foreach ($part in ([string]$item).Split(',')) {
                $t = $part.Trim()
                if ($wanted.ContainsKey(([string]$pf.Protocol).ToLowerInvariant() + ':' + $t)) { $matchedPorts += $t }
            }
        }
        $out += @{
            name = $ruleName
            display_name = [string]$rule.DisplayName
            program = $program
            protocol = ([string]$pf.Protocol).ToLowerInvariant()
            ports = (@($matchedPorts) -join ',')
            direction = [string]$rule.Direction
            enabled = [string]$rule.Enabled
            profile = [string]$rule.Profile
        }
    }
    return @{ rules = $out }
}

$payload = Get-Payload
try {
    switch ($Op) {
        'shortcut-write' {
            $path = Write-Shortcut $payload
            Emit @{ ok = $true; path = $path }
        }
        'shortcut-read' {
            $info = Read-Shortcut $payload
            $info['ok'] = $true
            Emit $info
        }
        'shortcut-delete' {
            $path = [string]$payload['path']
            $deleted = $false
            if (Test-Path -LiteralPath $path) {
                Remove-Item -LiteralPath $path -Force -ErrorAction Stop
                $deleted = $true
            }
            Emit @{ ok = $true; path = $path; deleted = $deleted }
        }
        'shell-notify' {
            [AppPublishShell]::Notify()
            Emit @{ ok = $true }
        }
        'firewall-ensure' {
            $res = Ensure-Firewall $payload
            $res['ok'] = $true
            Emit $res
        }
        'firewall-query' {
            $res = Query-Firewall $payload
            $res['ok'] = $true
            Emit $res
        }
        'firewall-scan' {
            $res = Scan-Firewall $payload
            $res['ok'] = $true
            Emit $res
        }
        'firewall-remove' {
            $removed = @()
            foreach ($n in @($payload['names'])) {
                $name = [string]$n
                $existing = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
                if ($existing) {
                    Remove-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
                    $removed += $name
                }
            }
            Emit @{ ok = $true; removed = $removed }
        }
        default {
            Emit @{ ok = $false; error = ('unknown op: ' + $Op) }
        }
    }
} catch {
    Emit @{ ok = $false; error = $_.Exception.Message }
}'''


def _helper_path() -> Path:
    raw = _HELPER.encode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()[:12]
    folder = Path(tempfile.gettempdir()) / "app-publish"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"win-shell-{digest}.ps1"
    if not path.is_file() or path.stat().st_size != len(raw) + 3:
        tmp = path.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_text(_HELPER, encoding="utf-8-sig")
        os.replace(tmp, path)
    return path


def ps_shell(op: str, payload: dict | None = None, *, timeout: float = 120) -> dict:
    if os.name != "nt":
        raise AppPublishError("Windows shell operations are only available on Windows", code="platform_unsupported")
    helper = _helper_path()
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(helper),
        "-Op",
        op,
    ]
    if payload is not None:
        cmd += ["-PayloadB64", b64_json(payload)]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
    except subprocess.TimeoutExpired as exc:
        raise AppPublishError(
            f"PowerShell '{op}' timed out after {timeout}s",
            code="shell_timeout",
            details={"op": op},
        ) from exc
    except OSError as exc:
        raise AppPublishError(f"could not start PowerShell for '{op}': {exc}", code="shell_unavailable") from exc

    data: dict | None = None
    for line in reversed((proc.stdout or "").splitlines()):
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            data = parsed
            break
    if data is None:
        raise AppPublishError(
            f"PowerShell '{op}' returned no JSON result",
            code="shell_bridge_failed",
            details={"op": op, "exit_code": proc.returncode, "stdout": (proc.stdout or "")[-2000:], "stderr": (proc.stderr or "")[-2000:]},
        )
    if not data.get("ok", False):
        raise AppPublishError(
            str(data.get("error") or f"PowerShell '{op}' failed"),
            code="shell_op_failed",
            details={"op": op, "exit_code": proc.returncode},
        )
    return data


def shortcut_write(
    path: Path,
    *,
    target: str,
    arguments: str = "",
    working_dir: str = "",
    description: str = "",
    icon_location: str = "",
    aumid: str | None = None,
    window_style: int = 1,
) -> dict:
    return ps_shell(
        "shortcut-write",
        {
            "path": str(path),
            "target": target,
            "arguments": arguments,
            "working_dir": working_dir,
            "description": description,
            "icon_location": icon_location,
            "aumid": aumid or "",
            "window_style": window_style,
        },
    )


def shortcut_read(path: Path) -> dict:
    return ps_shell("shortcut-read", {"path": str(path)})


def shortcut_delete(path: Path) -> bool:
    return bool(ps_shell("shortcut-delete", {"path": str(path)}).get("deleted"))


def shell_notify() -> None:
    ps_shell("shell-notify", {})


def firewall_ensure(exe_path: Path, rules: list[dict]) -> dict:
    return ps_shell("firewall-ensure", {"exe_path": str(exe_path), "rules": rules}, timeout=180)


def firewall_query(names: list[str]) -> list[dict]:
    return list(ps_shell("firewall-query", {"names": names}, timeout=120).get("rules") or [])


def firewall_scan(queries: list[dict]) -> list[dict]:
    """Find existing Allow rules whose port filter intersects the given protocol/ports."""
    if not queries:
        return []
    return list(ps_shell("firewall-scan", {"queries": queries}, timeout=120).get("rules") or [])


def firewall_remove(names: list[str]) -> list[str]:
    if not names:
        return []
    return list(ps_shell("firewall-remove", {"names": names}).get("removed") or [])
