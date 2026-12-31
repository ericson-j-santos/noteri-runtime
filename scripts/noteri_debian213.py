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
$file=Join-Path $path 'validator213-debian-server-v1.cer'
if ((Get-FileHash -LiteralPath (Join-Path $path 'validator213-noteri-server-v1.cer') -Algorithm SHA256).Hash -ine '504aa2aa7727435e9fb1e818744c1b064e5f25efc1280d16e1a6400ca65e52d6') { exit 36 }
$client=[Security.Cryptography.RSA]::Create()
$pars=[Security.Cryptography.RSAParameters]::new()
$pars.Modulus=[Convert]::FromBase64String('luh1ckP74mrUwz4Dx45J5SgN+ttl9voSaO1e0ho7ZlO/DgSWLq2RKG1yH9emPwB1A/wufx+6F5uY58N3gaqH8RSqf9ZBJqlxLO2dfwYh+wtpUdIHVb9TK3vwv0ogG4x8HWn7eZL8fOdB6X5npZD6I8t/c8t0fGk/7FG1XPTSkgJRnYZokY7KKpdBcpFjQouzkoHdRcqXoT6DCOl4VMu5Nii23sdW2dQKSfMDU1tzgqgddT03SC1xnotOdVYy4fVGWCcPyUtP9I6/c5vw7RYT106GZP8UI8884//VtXiuw+RjwlSPbXnEggwhICDx24/Kof086SDtI3n4I2bLWwtIlcR8CcFvh12F1sPU4LoPa+u4XXAkcDYMW6/XqVQFEwpUi8pblm4U/8s8YiXNTehNMqSgNJ0hTjSC5QfN8lPzj9CsNaotbVocuVq7VPd155EGmEOn5wnYNiz3oQLUk3XHAE4PdElwMMr4eTzQ9nOL+GTowE/+/O7fEYGhDpcA3937')
$pars.Exponent=[byte[]](1,0,1)
$client.ImportParameters($pars)
$sha=[Security.Cryptography.HashAlgorithmName]::SHA256
$pad=[Security.Cryptography.RSASignaturePadding]::Pkcs1
if (!$client.VerifyData([Convert]::FromBase64String('MIIB0QIBADAkMSIwIAYDVQQDDBlkZWJpYW45NTQucGMyNHg3LmludGVybmFsMIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAluh1ckP74mrUwz4Dx45J5SgN+ttl9voSaO1e0ho7ZlO/DgSWLq2RKG1yH9emPwB1A/wufx+6F5uY58N3gaqH8RSqf9ZBJqlxLO2dfwYh+wtpUdIHVb9TK3vwv0ogG4x8HWn7eZL8fOdB6X5npZD6I8t/c8t0fGk/7FG1XPTSkgJRnYZokY7KKpdBcpFjQouzkoHdRcqXoT6DCOl4VMu5Nii23sdW2dQKSfMDU1tzgqgddT03SC1xnotOdVYy4fVGWCcPyUtP9I6/c5vw7RYT106GZP8UI8884//VtXiuw+RjwlSPbXnEggwhICDx24/Kof086SDtI3n4I2bLWwtIlcR8CcFvh12F1sPU4LoPa+u4XXAkcDYMW6/XqVQFEwpUi8pblm4U/8s8YiXNTehNMqSgNJ0hTjSC5QfN8lPzj9CsNaotbVocuVq7VPd155EGmEOn5wnYNiz3oQLUk3XHAE4PdElwMMr4eTzQ9nOL+GTowE/+/O7fEYGhDpcA3937AgMBAAGgAA=='),[Convert]::FromBase64String('IbUPtFCmti4z/Nj81cMge0mEQoIhAq3ol+9WuW3zVTO7UpBms+aQJ89cZrpOpt14tdetCUjMoFtUKjOxzx5GB887pPWcmkN9achQwhKRBDRY6qRLbfrGBOO39cj4H3R8ivFn1P/wNknuyIOD95DeE1JBe4qpagB9J49dqHnnQ1AElqyXsVsZQby5N3y0buWktAj4FO9dF5SQqIb7F7y0R8rN7lPsKx3TVFvOKF0jWA74yAe95Jq2r6MrNjbieNXg0jF40HDgdLpSzthbo5Ug7zQnyrKf0hpTEfRqxJTnSHwBH1RSkbhUJCTrcTuWU2L0jYxTJLJA5dVH15euuWNkC9kYYnV9NBeZ3b/WCtO1qprCFJ0eq+oqVwPfhzk6vmrhAUgeFM+R+yX+/ChlK2YcCdtK//3JKB/Qpt4H4pYPy/bCoMiIuvyQhwW3OJ4i8XfIkku+GOLOqxYwKn3VZF++nLPV/bDkgNhnW803ouE0/RKjLh0gzGIBOsjTbdkD2Zik'),$sha,$pad)) { exit 52 }
$cn='CN=debian954.pc24x7.internal'
if (!(Test-Path -LiteralPath $file) -and $create) {
    $request=[Security.Cryptography.X509Certificates.CertificateRequest]::new($cn,$client,$sha,$pad)
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]::new($false,$false,0,$true))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature,$true))
    $san=[Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
    $san.AddDnsName('debian954.pc24x7.internal')
    $request.CertificateExtensions.Add($san.Build())
    $oids=[Security.Cryptography.OidCollection]::new()
    $null=$oids.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($oids,$true))
    $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509SubjectKeyIdentifierExtension]::new($request.PublicKey,$false))
    $serial=[Convert]::FromBase64String('3XlBzNCeJyX0SbWeS2TGfg==')
    $now=[DateTimeOffset]::UtcNow
    $cert=$request.Create($c,$now.AddMinutes(-2),$now.AddDays(90),$serial)
    $f=[IO.File]::Open($file,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try { $f.Write($cert.RawData,0,$cert.RawData.Length); $f.Flush($true) } finally { $f.Dispose() }
}
if (!(Test-Path -LiteralPath $file -PathType Leaf) -or ((Get-Item -LiteralPath $file).Attributes -band [IO.FileAttributes]::ReparsePoint)) { exit 53 }
$leaf=[Security.Cryptography.X509Certificates.X509Certificate2]::new([IO.File]::ReadAllBytes($file))
if ($leaf.HasPrivateKey -or $leaf.Subject -cne $cn -or $leaf.Issuer -cne $c.Subject -or $leaf.NotAfter -le (Get-Date)) { exit 54 }
$pk=[Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($leaf)
if ([Convert]::ToBase64String($pk.ExportParameters($false).Modulus) -cne 'luh1ckP74mrUwz4Dx45J5SgN+ttl9voSaO1e0ho7ZlO/DgSWLq2RKG1yH9emPwB1A/wufx+6F5uY58N3gaqH8RSqf9ZBJqlxLO2dfwYh+wtpUdIHVb9TK3vwv0ogG4x8HWn7eZL8fOdB6X5npZD6I8t/c8t0fGk/7FG1XPTSkgJRnYZokY7KKpdBcpFjQouzkoHdRcqXoT6DCOl4VMu5Nii23sdW2dQKSfMDU1tzgqgddT03SC1xnotOdVYy4fVGWCcPyUtP9I6/c5vw7RYT106GZP8UI8884//VtXiuw+RjwlSPbXnEggwhICDx24/Kof086SDtI3n4I2bLWwtIlcR8CcFvh12F1sPU4LoPa+u4XXAkcDYMW6/XqVQFEwpUi8pblm4U/8s8YiXNTehNMqSgNJ0hTjSC5QfN8lPzj9CsNaotbVocuVq7VPd155EGmEOn5wnYNiz3oQLUk3XHAE4PdElwMMr4eTzQ9nOL+GTowE/+/O7fEYGhDpcA3937') { exit 55 }
@{der=[Convert]::ToBase64String($leaf.RawData);sha256=$hash;protected=$true} | ConvertTo-Json -Compress

"""


def mode(args):
    if args == ["--inspect"]:
        return False
    if args == ["--confirm","CERTIFY-DEBIAN-213"]:
        return True
    raise ValueError()


TRANSPORT={"version":1,"host":"DESKTOP-PDQK954","operation":"REGISTER_LINUX_VALIDATOR_213","ca_sha256":"2bf9d853c1a076e0c7f279f3e1bb113c958054dbd12d0c85155ba8eef83f4e3b","desktop_tls_sha256":"ac9c4b24088dee6534591cea6bfc183e689e5d336889d357d2c431d4be628f09","noteri_tls_sha256":"504aa2aa7727435e9fb1e818744c1b064e5f25efc1280d16e1a6400ca65e52d6","guest_tls_sha256":"e2bf1526ee58d5f90a7a96cc910009a5e0ae47ba831eaac79abd7a8eb10b313c","guest_public_key":"j/fA75suLvjX9yXgCH+Kz+LMShscD2Q3U4F/NaeYLig=","noteri_name":"noteri.pc24x7.internal","guest_name":"debian954.pc24x7.internal","desktop_commitment":"6d4262aea732331bf36fbf224ec8002c19f21969462505468a05deb42d8fbea4","debian_commitment":"22c794c1fb008494183ac5ef95b432da2ce1b4227ea1203a5bf1b96cbc1e4080"}


def readiness(root):
    import os
    result={"policy":False,"issuer":False,"session":False,"github":"unavailable"}
    path=root/"policy.json"
    if path.is_file() and path.resolve(strict=True)==path:
        trust=json.loads(path.read_text("utf-8-sig")).get("validator213_954")
        if isinstance(trust,dict):
            result["policy"]=all(trust.get(k)==TRANSPORT[k] for k in
                ("operation","host","desktop_tls_sha256","guest_tls_sha256","noteri_tls_sha256","guest_public_key"))
            result["issuer"]=bool(trust.get("public_key") and trust.get("public_key")!=trust.get("guest_public_key"))
            result["session"]=isinstance(trust.get("approved_session"),dict)
    cli=Path(r"C:\Program Files\GitHub CLI\gh.exe")
    if not cli.is_file() or cli.resolve()!=cli:
        return result
    env={k:v for k,v in os.environ.items() if k.upper() in
         {"USERPROFILE","SYSTEMROOT","WINDIR","LOCALAPPDATA","APPDATA","TEMP","TMP","SYSTEMDRIVE"}}
    env.update(GH_HOST="github.com",GH_PROMPT_DISABLED="1",GIT_TERMINAL_PROMPT="0")
    def get(path):
        p=subprocess.run([str(cli),"api","--method","GET",path],stdin=subprocess.DEVNULL,
                         capture_output=True,timeout=8,env=env)
        return json.loads(p.stdout) if not p.returncode else {}
    try:
        result["github"]="identity_unverified"
        if get("user").get("login","").casefold()!="ericson-j-santos":
            return result
        result["github"]="registry_unavailable"
        data=get("repos/ericson-j-santos/noteri-runtime/actions/runners?per_page=100")
        rows=data.get("runners")
        if not isinstance(rows,list) or len(rows)!=data.get("total_count"):
            return result
        matches=[r for r in rows if r.get("name","").casefold()=="noteri-linux-validate213"
                 or any(q.get("name")=="far4025-independent-validator" for q in r.get("labels",[]))]
        result["github"]="absent" if not matches else "reconcile"
        if (len(matches)==1 and matches[0].get("name")=="Noteri-linux-validate213"
                and matches[0].get("os","").casefold()=="linux" and matches[0].get("id")!=21
                and any(q.get("name")=="far4025-independent-validator" for q in matches[0]["labels"])):
            item=matches[0]
            labels={x["name"].casefold() for x in item["labels"]}
            if ({"self-hosted","linux","x64","far4025-independent-validator"}<=labels
                    and item.get("status") in ("online","offline") and type(item.get("id")) is int
                    and (item["status"]=="online" or item.get("busy") is False)):
                result["github"]=item["status"]
                result["validator_id"]=item["id"]
    except Exception:
        pass
    return result

def transport(args):
    import os,hashlib
    if read()!="DISTINCT" or read()!="DISTINCT":
        return 18
    root=Path(os.environ["LOCALAPPDATA"])/"ReqSys"/"CommandGateway"/"config"
    def safe(path):
        if path.resolve(strict=True)!=path:
            raise ValueError()
        return path
    safe(root)
    for file,field in (("validator213-noteri-server-v1.cer","noteri_tls_sha256"),
                       ("validator213-debian-server-v1.cer","guest_tls_sha256"),
                       ("validator213-954-client-v1.cer","desktop_tls_sha256")):
        raw=safe(root/file).read_bytes()
        if hashlib.sha256(raw).hexdigest()!=TRANSPORT[field]:
            return 58
    path=root/"validator213"
    if args==["--confirm","TRANSPORT-NOTERI-213"]:
        path.mkdir(exist_ok=True)
    dest=safe(path)/"transport.json"
    if args==["--confirm","TRANSPORT-NOTERI-213"] and not os.path.lexists(dest):
        with dest.open("x",encoding="ascii") as fp:
            json.dump(TRANSPORT,fp,sort_keys=True)
            fp.flush()
            os.fsync(fp.fileno())
    if safe(dest).stat().st_size>=4096 or dest.read_text()!=json.dumps(TRANSPORT,sort_keys=True):
        return 59
    print(json.dumps(dict(audit=readiness(root) if args==["--transport-info"] else {},digest=hashlib.sha256(json.dumps(TRANSPORT,sort_keys=True,separators=(",",":")).encode()).hexdigest())))
    return 0

def run(args):
    if args in (["--confirm","TRANSPORT-NOTERI-213"],["--transport-info"]):
        return transport(args)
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

