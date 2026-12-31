"""Bind the independently verified issuer without minting a session."""
import os,sys,json,hashlib,tempfile,ctypes
from pathlib import Path
from noteri_issuer213 import preflight,check,canon,prove,load,wrapping_key,TRANSPORT,readiness
PIN="79130a01ddc118ae4fcbd2f37b1e169428e3509e05d5a897f2e30107f9ac09d4"
RULES="8b1314b304b4a2f4ae1ea5d21da1f8b0225ac294"
def unique(items):
    data=dict(items)
    check(len(data)==len(items),71)
    return data

def read(path):
    check(path.resolve(strict=True)==path and path.is_file() and path.stat().st_size<524288,72)
    return json.loads(path.read_bytes(),object_pairs_hook=unique)

def bind(data,proof):
    check(data.get("require_session_bootstrap") is True and data.get("require_preflight_snapshot") is True
          and data.get("platform")=="windows",73)
    check(hashlib.sha256(canon(proof)).hexdigest()==PIN,74)
    trust=dict(TRANSPORT,public_key=proof["identity"]["key"],issuer_proof_sha256=PIN,
               require_independent_approval=True,max_session_seconds=300,one_shot=True)
    if "validator213_954" in data:
        check(data["validator213_954"]==trust,75)
    return dict(data,validator213_954=trust)

def install(path,old,new,exists):
    with tempfile.NamedTemporaryFile(dir=path.parent,delete=False) as f:
        f.write(canon(new))
        f.flush()
        os.fsync(f.fileno())
    try:
        check(read(Path(f.name))==new,76)
        if exists:
            backup=path.with_name("policy.before-validator213.json")
            check(not os.path.lexists(backup) and read(path)==old,77)
            replace=ctypes.WinDLL("kernel32.dll",winmode=0x800).ReplaceFileW
            check(replace(str(path),f.name,str(backup),0,None,None),78)
            check(read(backup)==old,79)
        else:
            os.link(f.name,path)
    finally:
        if os.path.exists(f.name):
            os.unlink(f.name)

def main(create):
    folder=preflight()
    path=folder.parent/"policy.json"
    proof=prove(load(folder/"issuer213.json"))
    check(wrapping_key(False)[1]==proof["identity"]["wrapper"],80)
    exists=os.path.lexists(path)
    if exists:
        old=read(path)
    else:
        check(create and os.environ.get("EXPECTED_RULES_SHA")==RULES,81)
        base=Path(os.environ["GITHUB_WORKSPACE"])/"_rules"/"config"/"command-gateway.policy.json"
        old=read(base)
        check(hashlib.sha256(canon(old)).hexdigest()=="e5f553e94bcc91a5423175218336db50c28825ef44e3f73833c38aafef8d5f3b",82)
    new=bind(old,proof)
    if old!=new:
        check(create and readiness(folder.parent)["github"]=="absent",83)
        install(path,old,new,exists)
    check(read(path)==new,84)
    audit=readiness(folder.parent)
    check(audit["policy"] and audit["issuer"] and not audit["session"],85)
    print(json.dumps(dict(audit=audit,pin=PIN)))

if __name__=="__main__":
    try:
        check(sys.argv[1:] in (["--inspect"],["--confirm","BIND-POLICY-213"]),86)
        main(sys.argv[1]=="--confirm")
    except Exception:
        sys.exit(87)
