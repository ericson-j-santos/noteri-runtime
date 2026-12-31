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
$file=Join-Path $path 'validator213-954-client-v1.cer'
$client=[Security.Cryptography.RSA]::Create()
$pars=[Security.Cryptography.RSAParameters]::new()
$pars.Modulus=[Convert]::FromBase64String('yjr8L9w6daVQUmUGVt9PZe9VQyxwXWyn4dTWr0DqsE61a8Fp4aEo2l5tLhOuYCdP8TPNecB7O3Frf87bVYiTFFc27QPs8xTWJcvUNEZ5LdIx5rM/ecoHSKCQS2sKC0yr/2GKDuKH1i1+TzCSN7L19Ix9wNBdet8w6hXRDKsYVFjjQ3aol36affqFnAZfNtHi9Ydj5NZAZm/Ilf009Q/hCnCkR4/JBBdmOhT8xcCDYng0VO5NvsVn491FusIjM0woal3guZree5FYNaRU9y9hOT449WIFo3b7HbLos/sR9abpTTDG98OwPMGvpKgv2ov+5zl2du3FJd/KKdRJc1+91hEdiqwqYYgvUVC1UUXTaUyBSVl1fum7o2l4Aem8hv9r7u1A6B2Ia/2xuGJO+Uk41z4XvJjMfT4CnWQHml2jTOUBP2y8dWujT3qnom2M0WAbpUCHTtDF1JCSi+8BZPq0lUSSvsUUC4RIZVQYubtBRGwnY39pW4bLzupI1wCDnkmt')
$pars.Exponent=[byte[]](1,0,1)
$client.ImportParameters($pars)
$sha=[Security.Cryptography.HashAlgorithmName]::SHA256
$pad=[Security.Cryptography.RSASignaturePadding]::Pkcs1
if (!$client.VerifyData([Convert]::FromBase64String('MIIB2wIBADAuMSwwKgYDVQQDEyNQQzI0eDcgVmFsaWRhdG9yMjEzIERFU0tUT1AtUERRSzk1NDCCAaIwDQYJKoZIhvcNAQEBBQADggGPADCCAYoCggGBAMo6/C/cOnWlUFJlBlbfT2XvVUMscF1sp+HU1q9A6rBOtWvBaeGhKNpebS4TrmAnT/EzzXnAeztxa3/O21WIkxRXNu0D7PMU1iXL1DRGeS3SMeazP3nKB0igkEtrCgtMq/9hig7ih9Ytfk8wkjey9fSMfcDQXXrfMOoV0QyrGFRY40N2qJd+mn36hZwGXzbR4vWHY+TWQGZvyJX9NPUP4QpwpEePyQQXZjoU/MXAg2J4NFTuTb7FZ+PdRbrCIzNMKGpd4Lma3nuRWDWkVPcvYTk+OPViBaN2+x2y6LP7EfWm6U0wxvfDsDzBr6SoL9qL/uc5dnbtxSXfyinUSXNfvdYRHYqsKmGIL1FQtVFF02lMgUlZdX7pu6NpeAHpvIb/a+7tQOgdiGv9sbhiTvlJONc+F7yYzH0+Ap1kB5pdo0zlAT9svHVro096p6JtjNFgG6VAh07QxdSQkovvAWT6tJVEkr7FFAuESGVUGLm7QURsJ2N/aVuGy87qSNcAg55JrQIDAQABoAA='),[Convert]::FromBase64String('VkJ13USVos62emEBOl9+aorO/ElXgpQCqvE9ddKVsgdpg1/SgKYUC0jb8fmM4BiZ1nR7RQdEBXBkp+TRCnCBOUD4bW7S3yT19+kM1RneEuO42Sf01Jdpa6/XmJH/GWrsIRdUofRt8dmlOf8V55P8gM8fuNMCXwccH/wbHsTYhpfajS7VQFH3vNguxGhcJsawlUc1vs4fifmCAVbgNly6WRYHWZVYNVkvwPc18k0Lps0JiEpTTKvFQjvFGYpnSzWdGvrQUnqgBvVb4fQONdko67jrhHATGxmyqy0+dwLgYL6AREbtZaKOjwOLMzx6RWQEWHx4F6uXKl1vwR+bbdk5BZl+mm7XcntkvLqMtVrHxSCprV3W5OLO9V5FkVGNA+N1mOTFpXLuMfJs72suI6VBR+DLYen1UpkG5u/0Yq8gulTIkwzD5X+Soi2UYhLK6Q1amUra1B9xXOk6pDnMx8E+60w2PSUtehVJQtmcVduBBz1pzQ5x64jnxPwq/ND9GRLZ'),$sha,$pad)) { exit 52 }
$cn='CN=PC24x7 Validator213 DESKTOP-PDQK954'
if (!(Test-Path -LiteralPath $file) -and $create) {
    $request=[Security.Cryptography.X509Certificates.CertificateRequest]::new($cn,$client,$sha,$pad)
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false,$false,0,$true))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,$true))
    $oids=[Security.Cryptography.OidCollection]::new()
    $null=$oids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.2'))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids,$true))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($request.PublicKey,$false))
    $serial=[Convert]::FromBase64String('+vcykUbb6KeN9saSNSn5IQ==')
    $now=[DateTimeOffset]::UtcNow
    $cert=$request.Create($c,$now.AddMinutes(-2),$now.AddDays(90),$serial)
    $f=[IO.File]::Open($file,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $f.Write($cert.RawData,0,$cert.RawData.Length); $f.Flush($true) } finally { $f.Dispose() }
}
if (!(Test-Path -LiteralPath $file -PathType Leaf) -or ((Get-Item -LiteralPath $file).Attributes -band [IO.FileAttributes]::ReparsePoint)) { exit 53 }
$leaf=[Security.Cryptography.X509Certificates.X509Certificate2]::new([IO.File]::ReadAllBytes($file))
if ($leaf.HasPrivateKey -or $leaf.Subject -cne $cn -or $leaf.Issuer -cne $c.Subject -or $leaf.NotAfter -le (Get-Date)) { exit 54 }
$pk=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($leaf)
if ([Convert]::ToBase64String($pk.ExportParameters($false).Modulus) -cne 'yjr8L9w6daVQUmUGVt9PZe9VQyxwXWyn4dTWr0DqsE61a8Fp4aEo2l5tLhOuYCdP8TPNecB7O3Frf87bVYiTFFc27QPs8xTWJcvUNEZ5LdIx5rM/ecoHSKCQS2sKC0yr/2GKDuKH1i1+TzCSN7L19Ix9wNBdet8w6hXRDKsYVFjjQ3aol36affqFnAZfNtHi9Ydj5NZAZm/Ilf009Q/hCnCkR4/JBBdmOhT8xcCDYng0VO5NvsVn491FusIjM0woal3guZree5FYNaRU9y9hOT449WIFo3b7HbLos/sR9abpTTDG98OwPMGvpKgv2ov+5zl2du3FJd/KKdRJc1+91hEdiqwqYYgvUVC1UUXTaUyBSVl1fum7o2l4Aem8hv9r7u1A6B2Ia/2xuGJO+Uk41z4XvJjMfT4CnWQHml2jTOUBP2y8dWujT3qnom2M0WAbpUCHTtDF1JCSi+8BZPq0lUSSvsUUC4RIZVQYubtBRGwnY39pW4bLzupI1wCDnkmt') { exit 55 }
@{der=[Convert]::ToBase64String($leaf.RawData);sha256=$hash;protected=$true} | ConvertTo-Json -Compress

"""


def mode(args):
    if args == ["--inspect"]:
        return False
    if args == ["--confirm","CERTIFY-954-213"]:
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
