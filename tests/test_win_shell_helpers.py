"""PowerShell boundary tests that need no administrator rights or real firewall changes."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

import pytest

from app_publish import win_shell
from app_publish.util import b64_json

pytestmark = pytest.mark.skipif(not win_shell.os.name == "nt", reason="Windows PowerShell only")


def _helper_prefix() -> str:
    marker = "$payload = Get-Payload"
    text = win_shell._HELPER
    idx = text.index(marker)
    prefix = text[:idx]
    prefix = re.sub(r"^param\(.*?\n\)\s*\n", "", prefix, count=1, flags=re.S)
    return prefix


def _run_ps(tmp_path: Path, body: str) -> dict:
    script = tmp_path / "helper_test.ps1"
    script.write_text(_helper_prefix() + "\n" + body + "\n", encoding="utf-8-sig")
    proc = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=120,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    for line in reversed(proc.stdout.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            return json.loads(line)
    raise AssertionError(f"no JSON output from PowerShell:\n{proc.stdout}\n{proc.stderr}")


def test_payload_nested_values_ports_and_profile(tmp_path):
    payload = {
        "rules": [
            {
                "name": "DemoRule",
                "display_name": "Friendly Rule",
                "ports": [8770, 8771],
                "profile": "private,public",
            }
        ],
        "single": {"x": 7},
    }
    body = f"""
$PayloadB64 = '{b64_json(payload)}'
$p = Get-Payload
$r = @($p['rules'])[0]
$out = @{{
    name_dot = [string]$r.name
    name_index = [string]$r['name']
    display = [string]$r.display_name
    ports = (@($r.ports | ForEach-Object {{ [string]$_ }}) -join ',')
    ports_index = (@($r['ports'] | ForEach-Object {{ [string]$_ }}) -join ',')
    profile = Convert-Profile ([string]$r.profile)
    single_x = [int]$p['single']['x']
}}
$out | ConvertTo-Json -Compress
"""
    out = _run_ps(tmp_path, body)
    assert out["name_dot"] == "DemoRule"
    assert out["name_index"] == "DemoRule"
    assert out["display"] == "Friendly Rule"
    assert out["ports"] == "8770,8771"
    assert out["ports_index"] == "8770,8771"
    assert out["profile"] == "Private,Public"
    assert out["single_x"] == 7


def test_firewall_ensure_is_transactional_with_mocked_cmdlets(tmp_path):
    rules = [
        {
            "name": "DemoRule",
            "display_name": "Friendly Rule",
            "direction": "inbound",
            "protocol": "tcp",
            "ports": [8770, 8771],
            "profile": "private",
            "description": "demo",
        }
    ]
    body = f"""
$script:RuleName = 'DemoRule'
$script:Existing = $true
$script:NewFails = $true
$script:calls = @()
function Get-NetFirewallApplicationFilter {{ [CmdletBinding()] param([Parameter(ValueFromPipeline=$true)]$InputObject) process {{ }} }}
function Get-NetFirewallRule {{
    [CmdletBinding()]
    param([string]$Name, [Parameter(ValueFromPipeline=$true)]$InputObject)
    process {{
        if (-not $script:Existing) {{ return }}
        if (-not $Name) {{ return [pscustomobject]@{{ Name = $script:RuleName; Action = 'Allow' }} }}
        if ($Name -eq $script:RuleName) {{ return [pscustomobject]@{{ Name = $Name; Action = 'Allow' }} }}
        return
    }}
}}
function New-NetFirewallRule {{
    [CmdletBinding()]
    param([string]$Name, [string]$DisplayName, [string]$Description, [string]$Direction, [string]$Action, [string]$Protocol, [string[]]$LocalPort, [string]$Program, [string]$Profile, [string]$Enabled)
    $script:calls += ('new:' + $Name)
    if ($script:NewFails -and $Name -like ($script:RuleName + '.ap-tmp-*')) {{ throw 'simulated create failure' }}
}}
function Remove-NetFirewallRule {{ [CmdletBinding()] param([string]$Name) $script:calls += ('remove:' + $Name) }}
function Rename-NetFirewallRule {{ [CmdletBinding()] param([string]$Name, [string]$NewName) $script:calls += ('rename:' + $Name + '->' + $NewName) }}

$PayloadB64 = '{b64_json({"rules": rules})}'
$rules = @((Get-Payload)['rules'])
$err = ''
try {{ $null = Ensure-Firewall @{{ exe_path = 'C:\\Apps\\Demo\\demo.exe'; rules = $rules }} }} catch {{ $err = $_.Exception.Message }}
$resA = @{{ calls = @($script:calls); err = $err }}

$script:calls = @()
$script:NewFails = $false
$res = Ensure-Firewall @{{ exe_path = 'C:\\Apps\\Demo\\demo.exe'; rules = $rules }}
$resB = @{{ calls = @($script:calls); created = @($res['created']); removed = @($res['removed_block_rules']) }}

$script:calls = @()
$script:Existing = $false
$res2 = Ensure-Firewall @{{ exe_path = 'C:\\Apps\\Demo\\demo.exe'; rules = $rules }}
$resC = @{{ calls = @($script:calls); created = @($res2['created']) }}

@{{ a = $resA; b = $resB; c = $resC }} | ConvertTo-Json -Depth 6 -Compress
"""
    out = _run_ps(tmp_path, body)
    a = out["a"]
    assert len(a["calls"]) == 1 and a["calls"][0].startswith("new:DemoRule.ap-tmp-")
    assert not any(c.startswith("remove:") for c in a["calls"])
    assert "existing rule left unchanged" in a["err"]

    b = out["b"]
    assert b["calls"][0].startswith("new:DemoRule.ap-tmp-")
    assert b["calls"][1] == "remove:DemoRule"
    assert b["calls"][2].startswith("rename:DemoRule.ap-tmp-") and b["calls"][2].endswith("->DemoRule")
    assert b["created"] == ["DemoRule"]

    c = out["c"]
    assert c["calls"] == ["new:DemoRule"]
    assert c["created"] == ["DemoRule"]
