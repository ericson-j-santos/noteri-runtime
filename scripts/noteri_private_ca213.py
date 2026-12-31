"""Noteri #42. User-bound PC24x7 CA. No private material leaves Windows CNG."""
import json
from pathlib import Path
import subprocess
import sys

from noteri_identity213 import read

CONFIRM = "CREATE-PC24X7-CA213"
PS = r"""
$ErrorActionPreference = 'Stop'
$WarningPreference = 'SilentlyContinue'
$me = [Security.Principal.WindowsIdentity]::GetCurrent()
if ($env:COMPUTERNAME -ine 'Noteri' -or $me.IsSystem -or
    [Diagnostics.Process]::GetCurrentProcess().SessionId -lt 1 -or
    -not [Environment]::UserInteractive) { exit 21 }
$subject = 'CN=PC24x7 Validator213 Private CA'
$name = 'PC24x7-Validator213-CA-v1'
$provider = [Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
function CheckRoots {
    if (@(Get-ChildItem Cert:\LocalMachine\Root,Cert:\CurrentUser\Root |
        Where-Object {$_.Subject -match 'PC24x7'}).Count) { exit 22 }
}
function FindAuthority {
    Get-ChildItem Cert:\CurrentUser\My | Where-Object {
        $_.Subject -eq $subject -or ($_.Subject -match 'PC24x7' -and
        @($_.Extensions | Where-Object {$_.Oid.Value -eq '2.5.29.19' -and $_.CertificateAuthority}).Count)
    }
}
CheckRoots
$found = @(FindAuthority)
$created = $false
if ($found.Count -eq 0 -and $create) {
    if ([Security.Cryptography.CngKey]::Exists($name,$provider)) { exit 23 }
    $params = @{
        Type='Custom'
        Subject=$subject
        FriendlyName='PC24x7 Validator213 Private CA'
        CertStoreLocation='Cert:\CurrentUser\My'
        Provider=$provider.Provider
        Container=$name
        KeyAlgorithm='RSA'
        KeyLength=3072
        HashAlgorithm='SHA256'
        KeyExportPolicy='NonExportable'
        KeyProtection='ProtectHigh'
        KeyUsage=@('CertSign','CRLSign')
        TextExtension=@('2.5.29.19={critical}{text}ca=1&pathlength=0')
        NotAfter=(Get-Date).AddYears(2)
    }
    $new = New-SelfSignedCertificate @params
    $found = @(FindAuthority)
    if ($found.Count -ne 1 -or $new.Thumbprint -ne $found[0].Thumbprint) { exit 24 }
    $created = $true
}
CheckRoots
if ($found.Count -ne 1) { exit 25 }
$c = $found[0]
$bc = @($c.Extensions | Where-Object {$_.Oid.Value -eq '2.5.29.19'})
$ku = @($c.Extensions | Where-Object {$_.Oid.Value -eq '2.5.29.15'})
if ($c.Subject -cne $subject -or $c.Issuer -cne $subject -or !$c.HasPrivateKey -or
    $c.NotAfter -le (Get-Date) -or $c.NotBefore -gt (Get-Date) -or
    $bc.Count -ne 1 -or !$bc[0].Critical -or !$bc[0].CertificateAuthority -or
    !$bc[0].HasPathLengthConstraint -or $bc[0].PathLengthConstraint -ne 0 -or
    $ku.Count -ne 1 -or [int]$ku[0].KeyUsages -ne 6) { exit 26 }
$rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($c)
try {
    if (!($rsa -is [Security.Cryptography.RSACng]) -or $rsa.KeySize -ne 3072 -or
        $rsa.Key.Provider.Provider -ne $provider.Provider -or $rsa.Key.KeyName -cne $name -or
        $rsa.Key.IsMachineKey -or [int]$rsa.Key.ExportPolicy -ne 0 -or
        (([int]$rsa.Key.UIPolicy.ProtectionLevel -band 2) -ne 2)) { exit 27 }
} finally { if ($rsa) { $rsa.Dispose() } }
$hash = [BitConverter]::ToString([Security.Cryptography.SHA256]::Create().ComputeHash($c.RawData)).Replace('-','')
@{sha256=$hash;created=$created;protected=$true} | ConvertTo-Json -Compress
"""


def mode(args):
    if args == ["--inspect"]:
        return False
    if args == ["--confirm", CONFIRM]:
        return True
    raise ValueError()


def run(args):
    create = mode(args)
    if read() != "DISTINCT" or read() != "DISTINCT":
        return 18
    shell = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
    command = ("$create=$true\n" if create else "$create=$false\n") + PS
    proc = subprocess.run([str(shell), "-NoProfile", "-Command", command],
                          capture_output=True, timeout=330 if create else 20)
    if proc.returncode:
        return proc.returncode if 21 <= proc.returncode <= 27 else 28
    data = json.loads(proc.stdout)
    digest = data["sha256"]
    if (data["protected"] is not True or len(digest) != 64 or
            any(ch not in "0123456789ABCDEF" for ch in digest)):
        return 29
    print(json.dumps({"protected": True, "sha256": digest}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(run(sys.argv[1:]))
    except Exception:
        sys.exit(30)
