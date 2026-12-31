"""Noteri only. Separate CNG envelope key for the Ed25519 reservation signer."""
import base64
import ctypes as ct
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

from noteri_identity213 import read
from noteri_debian213 import TRANSPORT, readiness

NAME = "PC24x7-Validator213-Issuer-v1"
PIN = "48ed09eb8533ecc7ecbcbb38aaacaf7f850d4c29417bc50d1bb5e74047c6bdcd"
DOMAIN = b"PC24x7/213/issuer-proof/v1\0"
SHELL = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
KEY = r"""
$ErrorActionPreference='Stop'
$p=[Security.Cryptography.CngProvider]::MicrosoftSoftwareKeyStorageProvider
$n='PC24x7-Validator213-Issuer-v1'
if ([Security.Principal.WindowsIdentity]::GetCurrent().IsSystem -or
    [Diagnostics.Process]::GetCurrentProcess().SessionId -lt 1 -or
    -not [Environment]::UserInteractive) { exit 41 }
if (![Security.Cryptography.CngKey]::Exists($n,$p)) {
    if (!$create) { exit 42 }
    $o=[Security.Cryptography.CngKeyCreationParameters]::new()
    $o.Provider=$p
    $o.ExportPolicy=[Security.Cryptography.CngExportPolicies]::None
    $o.KeyUsage=[Security.Cryptography.CngKeyUsages]::Decryption
    $o.UIPolicy=[Security.Cryptography.CngUIPolicy]::new([Security.Cryptography.CngUIProtectionLevels]3,$n)
    $o.Parameters.Add([Security.Cryptography.CngProperty]::new('Length',[BitConverter]::GetBytes([int]3072),0))
    $created=[Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::Rsa,$n,$o)
    $created.Dispose()
}
$k=[Security.Cryptography.CngKey]::Open($n,$p)
if ($k.IsMachineKey -or [int]$k.ExportPolicy -ne 0 -or $k.KeySize -ne 3072 -or
    $k.KeyUsage -ne [Security.Cryptography.CngKeyUsages]::Decryption -or
    ([int]$k.UIPolicy.ProtectionLevel -band 2) -ne 2) { exit 43 }
$r=[Security.Cryptography.RSACng]::new($k)
$pub=$r.ExportParameters($false)
if ([Convert]::ToBase64String($pub.Exponent) -cne 'AQAB') { exit 44 }
[Console]::WriteLine([Convert]::ToBase64String($pub.Modulus))
$r.Dispose()
$k.Dispose()
"""


def check(value, code=45):
    if not value:
        raise SystemExit(code)


def enc(value):
    return base64.b64encode(value).decode("ascii")


def dec(value):
    return base64.b64decode(value, validate=True)


def canon(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False,ensure_ascii=False).encode()


def load(path):
    check(path.resolve(strict=True)==path and path.is_file() and path.stat().st_size<=16384)
    return json.loads(path.read_bytes())


def preflight():
    check(sys.platform=="win32" and read()=="DISTINCT" and read()=="DISTINCT",46)
    root=Path(os.environ["LOCALAPPDATA"])/"ReqSys"/"CommandGateway"/"config"
    folder=root/"validator213"
    check(load(folder/"transport.json")==TRANSPORT and hashlib.sha256(canon(TRANSPORT)).hexdigest()==PIN,47)
    for suffix,field in (("954-client","desktop"),("noteri-server","noteri"),("debian-server","guest")):
        item=root/("validator213-"+suffix+"-v1.cer")
        check(item.resolve(strict=True)==item and hashlib.sha256(item.read_bytes()).hexdigest()==TRANSPORT[field+"_tls_sha256"],48)
    return folder


def wrapping_key(create):
    from cryptography.hazmat.primitives.asymmetric import rsa
    prefix="$create=$true\n" if create else "$create=$false\n"
    result=subprocess.run([SHELL,"-NoProfile","-Command",prefix+KEY],
                          capture_output=True,timeout=480 if create else 15)
    check(result.returncode==0,result.returncode if result.returncode in (41,42,43,44) else 49)
    modulus=dec(result.stdout.strip())
    check(len(modulus)==384)
    return rsa.RSAPublicNumbers(65537,int.from_bytes(modulus,"big")).public_key(),hashlib.sha256(modulus).hexdigest()


def unwrap(blob):
    # Decrypt only in this process. No application secret in arguments, pipes, files or logs.
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    class OAEP(ct.Structure):
        _fields_=[("alg",ct.c_wchar_p),("label",ct.c_void_p),("size",ct.c_uint32)]
    check(len(blob)==384)
    api=ct.WinDLL("ncrypt.dll",winmode=0x800)
    provider=ct.c_void_p()
    key=ct.c_void_p()
    pad=OAEP("SHA256",None,0)
    out=ct.create_string_buffer(384)
    size=ct.c_uint32()
    try:
        check(api.NCryptOpenStorageProvider(ct.byref(provider),"Microsoft Software Key Storage Provider",0)==0,51)
        check(api.NCryptOpenKey(provider,ct.byref(key),NAME,0,0)==0,52)
        check(api.NCryptDecrypt(key,blob,len(blob),ct.byref(pad),out,len(out),ct.byref(size),4)==0,53)
        check(size.value==32)
        return Ed25519PrivateKey.from_private_bytes(out[:32])
    finally:
        ct.memset(out,0,len(out))
        if key.value:
            api.NCryptFreeObject(key)
        if provider.value:
            api.NCryptFreeObject(provider)


def prove(record, signer=None):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    obj=record["identity"]
    check(set(obj)=={"key","transport","nonce","origin","operation","write","wrapper","envelope_hash"})
    check(obj["origin"]=="Noteri" and obj["transport"]==PIN and obj["write"] is False
          and obj["operation"]=="IDENTITY_PROOF_ONLY" and obj["key"]!=TRANSPORT["guest_public_key"]
          and len(dec(obj["nonce"]))==32 and hashlib.sha256(dec(record["envelope"])).hexdigest()==obj["envelope_hash"])
    message=DOMAIN+canon(obj)
    if signer is not None:
        record["signature"]=enc(signer.sign(message))
    Ed25519PublicKey.from_public_bytes(dec(obj["key"])).verify(dec(record["signature"]),message)
    return {"identity":obj,"signature":record["signature"]}


def provision(create):
    from cryptography.hazmat.primitives import serialization as ser,hashes
    from cryptography.hazmat.primitives.asymmetric import padding,ed25519
    folder=preflight()
    path=folder/"issuer213.json"
    fresh=not os.path.lexists(path)
    if fresh:
        check(create,54)
        audit=readiness(folder.parent)
        check(audit["github"]=="absent" and not audit["issuer"] and not audit["session"],55)
    public,wrapper=wrapping_key(fresh)
    if fresh:
        seed=secrets.token_bytes(32)
        key=ed25519.Ed25519PrivateKey.from_private_bytes(seed)
        raw=key.public_key().public_bytes(ser.Encoding.Raw,ser.PublicFormat.Raw)
        envelope=public.encrypt(seed,padding.OAEP(mgf=padding.MGF1(hashes.SHA256()),algorithm=hashes.SHA256(),label=None))
        del key,seed
        record=dict(envelope=enc(envelope),identity=dict(key=enc(raw),transport=PIN,nonce=enc(secrets.token_bytes(32)),
                    origin="Noteri",operation="IDENTITY_PROOF_ONLY",write=False,wrapper=wrapper,
                    envelope_hash=hashlib.sha256(envelope).hexdigest()))
        prove(record,unwrap(envelope))
        with tempfile.NamedTemporaryFile(dir=folder,delete=False) as fp:
            fp.write(canon(record))
            fp.flush()
            os.fsync(fp.fileno())
        try:
            os.link(fp.name,path)
        finally:
            os.unlink(fp.name)
    record=load(path)
    check(record["identity"]["wrapper"]==wrapper,56)
    print(json.dumps(prove(record)))


if __name__=="__main__":
    try:
        args=sys.argv[1:]
        check(args in (["--inspect"],["--confirm","PROVISION-ISSUER-213"]),57)
        provision(args[0]=="--confirm")
    except ImportError:
        sys.exit(58)
    except subprocess.TimeoutExpired:
        sys.exit(59)
    except Exception:
        sys.exit(60)
