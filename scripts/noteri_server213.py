"""Noteri #42. User-bound PC24x7 CA. No private material leaves Windows CNG."""
import json
from pathlib import Path
import subprocess
import sys

from noteri_identity213 import read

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
if ($found.Count -eq 0) { exit 25 }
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
if ($hash -cne '2BF9D853C1A076E0C7F279F3E1BB113C958054DBD12D0C85155BA8EEF83F4E3B') { exit 31 }

$path=$env:LOCALAPPDATA
foreach ($part in 'ReqSys','CommandGateway','config') {
    $path=Join-Path $path $part
    if ($create -and !(Test-Path -LiteralPath $path)) { $null=New-Item -ItemType Directory -Path $path }
    if ((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint) { exit 51 }
}
if (!(Test-Path -LiteralPath $path -PathType Container) -or
    ((Get-Item -LiteralPath $path).Attributes -band [IO.FileAttributes]::ReparsePoint)) { exit 51 }
$file=Join-Path $path 'validator213-noteri-server-v1.cer'
$clientFile=Join-Path $path 'validator213-954-client-v1.cer'
if (!(Test-Path -LiteralPath $clientFile -PathType Leaf) -or
    (Get-FileHash -LiteralPath $clientFile -Algorithm SHA256).Hash -ine 'ac9c4b24088dee6534591cea6bfc183e689e5d336889d357d2c431d4be628f09') { exit 32 }
$policy=Join-Path $path 'policy.json'
$trust=$null
if (Test-Path -LiteralPath $policy -PathType Leaf) {
    $trust=(Get-Content -Raw -LiteralPath $policy | ConvertFrom-Json).validator213_954
}
$cn='CN=noteri.pc24x7.internal'
$keyName='PC24x7-Validator213-Noteri-Server-v1'
if (!(Test-Path -LiteralPath $file)) {
    if (!$create) { exit 53 }
    if ($null -ne $trust -or @(Get-ChildItem Cert:\CurrentUser\My | Where-Object {$_.Subject -eq $cn}).Count) { exit 33 }
    if (![Security.Cryptography.CngKey]::Exists($keyName,$provider)) {
        $opt=[Security.Cryptography.CngKeyCreationParameters]::new()
        $opt.Provider=$provider
        $opt.ExportPolicy=[Security.Cryptography.CngExportPolicies]::None
        $opt.KeyUsage=[Security.Cryptography.CngKeyUsages]::Signing
        $opt.Parameters.Add([Security.Cryptography.CngProperty]::new('Length',[BitConverter]::GetBytes([int]3072),0))
        $new=[Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::Rsa,$keyName,$opt)
        $new.Dispose()
    }
}
$key=[Security.Cryptography.CngKey]::Open($keyName,$provider)
if ($key.IsMachineKey -or [int]$key.ExportPolicy -ne 0 -or $key.KeySize -ne 3072 -or
    $key.KeyUsage -ne [Security.Cryptography.CngKeyUsages]::Signing) { exit 34 }
$server=[Security.Cryptography.RSACng]::new($key)
$sha=[Security.Cryptography.HashAlgorithmName]::SHA256
$pad=[Security.Cryptography.RSASignaturePadding]::Pkcs1
if (!(Test-Path -LiteralPath $file) -and $create) {
    $request=[Security.Cryptography.X509Certificates.CertificateRequest]::new($cn,$server,$sha,$pad)
    $san=[Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
    $san.AddDnsName('noteri.pc24x7.internal')
    $request.CertificateExtensions.Add($san.Build())
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false,$false,0,$true))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,$true))
    $oids=[Security.Cryptography.OidCollection]::new()
    $null=$oids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids,$true))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($request.PublicKey,$false))
    $serial=New-Object byte[] 16
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($serial)
    $now=[DateTimeOffset]::UtcNow
    $cert=$request.Create($c,$now.AddMinutes(-2),$now.AddDays(90),$serial)
    $f=[IO.File]::Open($file,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $f.Write($cert.RawData,0,$cert.RawData.Length); $f.Flush($true) } finally { $f.Dispose() }
}
if ((Get-Item -LiteralPath $file).Attributes -band [IO.FileAttributes]::ReparsePoint) { exit 54 }
$leaf=[Security.Cryptography.X509Certificates.X509Certificate2]::new([IO.File]::ReadAllBytes($file))
if ($leaf.HasPrivateKey -or $leaf.Subject -cne $cn -or $leaf.Issuer -cne $c.Subject -or $leaf.NotAfter -le (Get-Date)) { exit 54 }
$bound=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::CopyWithPrivateKey($leaf,$server)
if (!$bound.HasPrivateKey) { exit 55 }
$bound.Dispose()
$server.Dispose()
$key.Dispose()
@{der=[Convert]::ToBase64String($leaf.RawData);sha256=$hash;protected=$true} | ConvertTo-Json -Compress

"""


def mode(args):
    if args == ["--inspect"]:
        return False
    if args == ["--confirm","CERTIFY-NOTERI-213"]:
        return True
    raise ValueError()


def run(args):
    create = mode(args)
    if read() != "DISTINCT" or read() != "DISTINCT":
        return 18
    shell = Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
    command = ("$create=$true\n" if create else "$create=$false\n") + PS
    proc = subprocess.run([str(shell), "-NoProfile", "-Command", command],
                          capture_output=True, timeout=480 if create else 20)
    if proc.returncode == 53 and not create:
        print(json.dumps({"absent":True}))
        return 0
    if proc.returncode:
        return proc.returncode if 21 <= proc.returncode <= 55 else 28
    data = json.loads(proc.stdout)
    digest = data["sha256"]
    if (data["protected"] is not True or len(digest) != 64 or
            any(ch not in "0123456789ABCDEF" for ch in digest)):
        return 29
    print(json.dumps({"protected": True, "sha256": digest, "der": data["der"]}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(run(sys.argv[1:]))
    except subprocess.TimeoutExpired:
        sys.exit(56)
    except Exception:
        sys.exit(30)
