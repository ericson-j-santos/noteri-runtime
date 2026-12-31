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


def crypto():
    # Use only the OpenSSL 3 module already loaded by CPython's ssl extension.
    import ssl
    check(ssl.OPENSSL_VERSION_INFO[0]==3,61)
    kernel=ct.WinDLL("kernel32.dll",winmode=0x800)
    lookup=kernel.GetModuleHandleW
    lookup.restype=ct.c_void_p
    lookup.argtypes=[ct.c_wchar_p]
    handle=lookup("libcrypto-3.dll") or lookup("libcrypto-3-x64.dll")
    check(handle,62)
    return ct.CDLL(None,handle=handle)


def ed(raw,message=None,signature=None):
    lib=crypto()
    P,N,I,S=ct.c_void_p,ct.c_size_t,ct.c_int,ct.c_char_p
    def fn(name,ret,*args):
        f=getattr(lib,"EVP_"+name)
        f.restype=ret
        f.argtypes=args
        return f
    check(len(raw)==32)
    verify=signature is not None
    kind="public" if verify else "private"
    key=fn("PKEY_new_raw_"+kind+"_key_ex",P,P,S,S,S,N)(None,b"ED25519",None,raw,32)
    check(key,63)
    ctx=None
    try:
        size=N(64)
        out=ct.create_string_buffer(64)
        if message is None:
            check(not verify and fn("PKEY_get_raw_public_key",I,P,P,P)(key,out,ct.byref(size))==1 and size.value==32)
            return out[:32]
        ctx=fn("MD_CTX_new",P)()
        mode="DigestVerify" if verify else "DigestSign"
        check(ctx and fn(mode+"Init",I,P,P,P,P,P)(ctx,None,None,None,key)==1,64)
        if verify:
            check(len(signature)==64 and fn(mode,I,P,S,N,S,N)(ctx,signature,64,message,len(message))==1,65)
            return
        check(fn(mode,I,P,P,P,S,N)(ctx,out,ct.byref(size),message,len(message))==1 and size.value==64,66)
        return out.raw
    finally:
        if ctx:
            fn("MD_CTX_free",None,P)(ctx)
        fn("PKEY_free",None,P)(key)


def wrapping_key(create):
    prefix="$create=$true\n" if create else "$create=$false\n"
    result=subprocess.run([SHELL,"-NoProfile","-Command",prefix+KEY],
                          capture_output=True,timeout=480 if create else 15)
    check(result.returncode==0,result.returncode if result.returncode in (41,42,43,44) else 49)
    modulus=dec(result.stdout.strip())
    check(len(modulus)==384)
    return modulus,hashlib.sha256(modulus).hexdigest()


def envelope_op(blob, message=None):
    # Decrypt only in this process. No application secret in arguments, pipes, files or logs.
    class OAEP(ct.Structure):
        _fields_=[("alg",ct.c_wchar_p),("label",ct.c_void_p),("size",ct.c_uint32)]
    check(len(blob)==(32 if message is None else 384))
    api=ct.WinDLL("ncrypt.dll",winmode=0x800)
    provider=ct.c_void_p()
    key=ct.c_void_p()
    pad=OAEP("SHA256",None,0)
    out=ct.create_string_buffer(384)
    size=ct.c_uint32()
    try:
        check(api.NCryptOpenStorageProvider(ct.byref(provider),"Microsoft Software Key Storage Provider",0)==0,51)
        check(api.NCryptOpenKey(provider,ct.byref(key),NAME,0,0)==0,52)
        if message is None:
            check(api.NCryptEncrypt(key,blob,len(blob),ct.byref(pad),out,len(out),ct.byref(size),4)==0 and size.value==384,67)
            return out.raw
        check(api.NCryptDecrypt(key,blob,len(blob),ct.byref(pad),out,len(out),ct.byref(size),4)==0,53)
        check(size.value==32)
        return ed(out[:32],message)
    finally:
        ct.memset(out,0,len(out))
        if key.value:
            api.NCryptFreeObject(key)
        if provider.value:
            api.NCryptFreeObject(provider)


def prove(record, signer=None):
    obj=record["identity"]
    check(set(obj)=={"key","transport","nonce","origin","operation","write","wrapper","envelope_hash"})
    check(obj["origin"]=="Noteri" and obj["transport"]==PIN and obj["write"] is False
          and obj["operation"]=="IDENTITY_PROOF_ONLY" and obj["key"]!=TRANSPORT["guest_public_key"]
          and len(dec(obj["nonce"]))==32 and hashlib.sha256(dec(record["envelope"])).hexdigest()==obj["envelope_hash"])
    message=DOMAIN+canon(obj)
    if signer is not None:
        record["signature"]=enc(envelope_op(signer,message))
    ed(dec(obj["key"]),message,dec(record["signature"]))
    return {"identity":obj,"signature":record["signature"]}


def provision(create):
    folder=preflight()
    path=folder/"issuer213.json"
    fresh=not os.path.lexists(path)
    if fresh:
        check(create,54)
        audit=readiness(folder.parent)
        check(audit["github"]=="absent" and not audit["issuer"] and not audit["session"],55)
    crypto()
    public,wrapper=wrapping_key(fresh)
    if fresh:
        seed=secrets.token_bytes(32)
        raw=ed(seed)
        envelope=envelope_op(seed)
        del seed
        record=dict(envelope=enc(envelope),identity=dict(key=enc(raw),transport=PIN,nonce=enc(secrets.token_bytes(32)),
                    origin="Noteri",operation="IDENTITY_PROOF_ONLY",write=False,wrapper=wrapper,
                    envelope_hash=hashlib.sha256(envelope).hexdigest()))
        prove(record,envelope)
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
