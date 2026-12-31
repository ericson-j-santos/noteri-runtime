"""Aggregate-only, read-only inventory for the #42 private CA ceremony."""
import json
import subprocess
from pathlib import Path
from noteri_identity213 import read

CHECK = r"""
$ErrorActionPreference='Stop'
$me=[Security.Principal.WindowsIdentity]::GetCurrent()
$session=[Diagnostics.Process]::GetCurrentProcess().SessionId
$owned=@(Get-ChildItem Cert:\CurrentUser\My | Where-Object {$_.Subject -match 'PC24x7' -and $_.HasPrivateKey})
$cas=@($owned | Where-Object {$_.Extensions | Where-Object {$_.Oid.Value -eq '2.5.29.19' -and $_.CertificateAuthority}})
$root=@(Get-ChildItem Cert:\LocalMachine\Root,Cert:\CurrentUser\Root | Where-Object {$_.Subject -match 'PC24x7'})
$policy=Join-Path $env:LOCALAPPDATA 'ReqSys\CommandGateway\config\policy.json'
$trust=$false
if(Test-Path -LiteralPath $policy -PathType Leaf){
    $trust=$null -ne (Get-Content -Raw -LiteralPath $policy | ConvertFrom-Json).validator213_954
}
[ordered]@{
    interactive=($session -gt 0 -and [Environment]::UserInteractive)
    system=$me.IsSystem
    existing_ca=($cas.Count -gt 0)
    existing_root=($root.Count -gt 0)
    policy213=$trust
    cert_cmd=($null -ne (Get-Command New-SelfSignedCertificate -ErrorAction SilentlyContinue))
} | ConvertTo-Json -Compress
"""

if __name__ == "__main__":
    try:
        if read() != "DISTINCT" or read() != "DISTINCT":
            raise ValueError()
        shell = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        result = subprocess.run([str(shell), "-NoProfile", "-NonInteractive", "-Command", CHECK],
                                capture_output=True, timeout=20, check=True)
        data = json.loads(result.stdout)
        if set(data) != set("interactive system existing_ca existing_root policy213 cert_cmd".split()) or any(
                type(v) is not bool for v in data.values()):
            raise ValueError()
        print(json.dumps(dict(data, distinct=True)))
    except Exception:
        raise SystemExit("CA213_UNVERIFIED") from None
