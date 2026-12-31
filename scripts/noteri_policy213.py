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

def private_peer(local,remote):
    import subprocess,ipaddress
    cli=Path(r"C:\Program Files\Tailscale\tailscale.exe")
    if not cli.is_file() or cli.resolve()!=cli:return "not_installed",None
    try:
        proc=subprocess.run([str(cli),"status","--json"],stdin=subprocess.DEVNULL,
            capture_output=True,timeout=6,env={k:v for k,v in os.environ.items() if k.upper() in
            {"SYSTEMROOT","WINDIR","LOCALAPPDATA","USERPROFILE","PROGRAMDATA"}})
        if proc.returncode:return "unavailable",None
        data=json.loads(proc.stdout)
        if not isinstance(data,dict):return "unverified",None
        own=data.get("Self")
        if not isinstance(own,dict):return "inactive",None
        if data.get("BackendState")!="Running":return "inactive",None
        if data.get("Peer") is None:return "missing",None
        if not isinstance(data["Peer"],dict):return "unverified",None
        if data["BackendState"]!="Running" or own["HostName"].casefold()!=local.casefold():return "inactive",None
        peers=[v for v in data["Peer"].values() if v["HostName"].casefold()==remote.casefold()]
        if len(peers)!=1:return "missing" if not peers else "ambiguous",None
        peer=peers[0]
        if peer["Online"] is not True or peer["ID"]==own["ID"]:return "offline",None
        def v4(item):
            addresses=[ipaddress.ip_address(s) for s in item["TailscaleIPs"]]
            addr,=[ip for ip in addresses if ip in ipaddress.ip_network("100.64.0.0/10")]
            return str(addr)
        pair=(v4(own),v4(peer))
        if pair[0]!=pair[1]:return "available",pair
    except (ValueError,KeyError,TypeError,OSError,AttributeError,subprocess.TimeoutExpired):
        pass
    return "unverified",None


def route_flags(folder):
    # Only report presence of configured fields. Never disclose host paths or addresses.
    keys=("noteri_endpoint","guest_endpoint","agent_root","desktop_root","approved_session")
    present=set()
    def visit(obj):
        if isinstance(obj,dict):
            present.update(k for k in keys if obj.get(k))
            for v in obj.values(): visit(v)
        elif isinstance(obj,list):
            for v in obj: visit(v)
    for directory in (folder.parent,folder):
        for f in directory.glob("*.json"):
            if directory==folder.parent and f.name!="policy.json" and "213" not in f.name: continue
            if f.name=="issuer213.json" or not f.is_file() or f.resolve()!=f or f.stat().st_size>524288: continue
            visit(json.loads(f.read_bytes()))
    return "".join("1" if k in present else "0" for k in keys)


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
    print(json.dumps(dict(audit=audit,pin=PIN,routes=route_flags(folder))))



DESKTOP_SHA="d0462349c7681a6a262e2e3d610d3e3a913de06f"
REPO="ericson-j-santos/desktop-pc24x7-runtime"

def verify_request(request,run,jobs,trust,hardware):
    rid=request["run_id"]
    check(set(request)=={"run_id","desktop","machine","session_id","correlation_id"} and
          isinstance(rid,str) and rid.isascii() and rid.isdecimal() and str(run["id"])==rid,90)
    check(run["repository"]["full_name"]==REPO and run["head_sha"]==DESKTOP_SHA
          and run["head_branch"]=="main" and run["event"]=="workflow_dispatch"
          and run["status"]=="in_progress" and run["run_attempt"]==1 and run["workflow_id"]==475136604
          and run["actor"]["login"]==run["triggering_actor"]["login"]=="ericson-j-santos",91)
    matches=[j for j in jobs["jobs"] if j["name"]=="validator213"]
    check(len(matches)==1 and jobs["total_count"]==len(jobs["jobs"]),92)
    j=matches[0]
    check(j["status"]=="in_progress" and j["run_id"]==run["id"] and j["head_sha"]==DESKTOP_SHA
          and j["runner_name"]=="DESKTOP-PDQK954-runtime" and "self-hosted" in j["labels"]
          and any(s["name"]==TRANSPORT["operation"] and s["status"]=="in_progress" for s in j["steps"]),93)
    for k in ("session_id","correlation_id"):
        check(isinstance(request[k],str) and 1<=len(request[k])<=128 and request[k].isascii()
              and request[k].isprintable() and request[k].strip()==request[k],94)
    for k,pin in (("desktop","desktop_commitment"),("machine","debian_commitment")):
        check(hashlib.sha256(("host-compare-213-v1|"+request[k]).encode()).hexdigest()==TRANSPORT[pin],95)
    check(len({hardware,request["desktop"],request["machine"]})==3 and len(bytes.fromhex(hardware))==32,96)
    return dict(trust,desktop=request["desktop"],machine=request["machine"],noteri=hardware)


def approve_once(supervisor,stream,request,github_get,local_hardware):
    """Called only by the owner gateway on its authenticated 954 channel. No CLI grant."""
    import time
    from noteri_issuer213 import envelope_op,dec,enc,ed
    folder=preflight()
    path=folder.parent/"policy.json"
    old=read(path)
    record=load(folder/"issuer213.json")
    proof=prove(record)
    check(bind(old,proof)==old and wrapping_key(False)[1]==proof["identity"]["wrapper"],97)
    supervisor._peer213(stream,TRANSPORT["desktop_tls_sha256"])
    rid=request["run_id"]
    check(type(rid) is str and rid.isascii() and rid.isdecimal() and len(rid)<=20,90)
    url="repos/"+REPO+"/actions/runs/"+rid
    def validate():
        check(read(path)==old and readiness(folder.parent)["github"]=="absent",98)
        return verify_request(request,github_get(url),github_get(url+"/attempts/1/jobs?per_page=100"),
                              old["validator213_954"],local_hardware())
    trust=validate()
    now=int(time.time())
    a=dict(operation=TRANSPORT["operation"],run_id=rid,workflow_sha=DESKTOP_SHA,issued=now,expires=now+240,
           session_id=request["session_id"],correlation_id=request["correlation_id"],write=True)
    binding={k:trust[k] for k in ("host","desktop","machine","noteri","desktop_tls_sha256",
             "guest_tls_sha256","noteri_tls_sha256","guest_public_key","public_key")}
    raw=b"PC24x7/213/session/v1\0"+canon(dict(repository=REPO,attempt=1,issuer="Noteri",binding=binding,approval=a))
    with (folder/("decision-"+rid+".sha256")).open("x",encoding="ascii") as f:
        f.write(hashlib.sha256(raw).hexdigest())
        f.flush()
        os.fsync(f.fileno())
    sig=envelope_op(dec(record["envelope"]),raw)
    ed(dec(trust["public_key"]),raw,sig)
    check(validate()==trust and now<=time.time()<a["expires"],99)
    supervisor._peer213(stream,TRANSPORT["desktop_tls_sha256"])
    supervisor._frame213(stream,message=dict(a,signature=enc(sig)))


if __name__=="__main__":
    try:
        check(sys.argv[1:] in (["--inspect"],["--confirm","BIND-POLICY-213"]),86)
        if sys.argv[1]=="--inspect":
            import socket
            check(socket.gethostname().casefold()=="noteri",100)
            config=Path(os.environ["LOCALAPPDATA"])/"ReqSys"/"CommandGateway"/"config"
            audit=readiness(config)
            try: peer=private_peer("Noteri",TRANSPORT["host"])[0]
            except Exception: peer="unverified"
            import contextlib,io
            state="ok"
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    main(False)
            except SystemExit as e:
                state="blocked_"+str(int(e.code))
            except Exception as e:
                state="blocked_"+type(e).__name__
            print(json.dumps(dict(audit=audit,peer=peer,state=state)))
        else:
            main(True)
    except Exception:
        sys.exit(87)
