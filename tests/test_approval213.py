import pytest
import noteri_policy213 as n

@pytest.mark.parametrize("fault",["good","wrong_host","rerun","stale","duplicate","wrong_step","foreign","machine","other_proof"])
def test_approval(fault,monkeypatch):
    def digest(v):
        return n.hashlib.sha256(("host-compare-213-v1|"+v).encode()).hexdigest()
    owner=dict(login="ericson-j-santos")
    run=dict(id=17,repository=dict(full_name=n.REPO),head_sha=n.DESKTOP_SHA,head_branch="main",
             event="workflow_dispatch",status="in_progress",run_attempt=1,workflow_id=475136604,
             actor=owner,triggering_actor=owner)
    req=dict(run_id="17",desktop="1"*64,machine="2"*64,session_id="v213-4106da022f7d1ab598a506b0-"+"a"*32,correlation_id="desktop-213-17")
    trust=dict(desktop_commitment=digest(req["desktop"]),debian_commitment=digest(req["machine"]))
    monkeypatch.setattr(n,"TRANSPORT",dict(n.TRANSPORT,**trust))
    job=dict(run_id=17,name="validator213",status="in_progress",head_sha=n.DESKTOP_SHA,
             runner_name="DESKTOP-PDQK954-runtime",labels=["self-hosted"],
             steps=[dict(name=n.TRANSPORT["operation"],status="in_progress")])
    jobs=dict(total_count=1,jobs=[job])
    if fault=="other_proof":req["session_id"]="validator213-"+"a"*64+"-"+"b"*32
    if fault=="wrong_host":job["runner_name"]="Noteri-runtime"
    if fault=="rerun":run["run_attempt"]=2
    if fault=="stale":run["head_sha"]="a"*40
    if fault=="duplicate":jobs.update(total_count=2,jobs=[job,job])
    if fault=="wrong_step":job["steps"][0]["status"]="completed"
    if fault=="foreign":run["actor"]=dict(login="other")
    if fault=="machine":req["machine"]="4"*64
    def check():return n.verify_request(req,run,jobs,trust,"3"*64)
    if fault=="good":assert check()["noteri"]=="3"*64
    else:
        with pytest.raises(SystemExit):check()


@pytest.mark.parametrize("fault",["ok","expired","owner_readonly","different_job","different_peer","wrong_reservation","dirty","wrong_revision"])
def test_gateway_exchange(monkeypatch,tmp_path,fault):
    from types import SimpleNamespace
    op=n.TRANSPORT["operation"]
    for name,value in dict(GITHUB_REPOSITORY="ericson-j-santos/noteri-runtime",GITHUB_RUN_ATTEMPT="1",
         RUNNER_NAME="Noteri-runtime",GITHUB_ACTOR="ericson-j-santos",GITHUB_TRIGGERING_ACTOR="ericson-j-santos",
         GITHUB_EVENT_NAME="workflow_dispatch",GITHUB_RUN_ID="60",GITHUB_WORKFLOW_SHA="a"*40).items():
        monkeypatch.setenv(name,value)
    monkeypatch.setattr(n.time,"time",lambda:105)
    monkeypatch.setattr(n,"preflight",lambda:tmp_path)
    gw=SimpleNamespace(load_policy=lambda path:dict(require_session_bootstrap=True,require_preflight_snapshot=True))
    events=[]
    def peer(stream,pin):
        assert pin==n.TRANSPORT["desktop_tls_sha256"]
        if fault=="different_peer":raise SystemExit(1)
    def frame(stream,message=None,timeout=None):
        if message:events.append(message)
        else:return dict(run_id="42")
    def decision(s,stream,req,get,hardware,deadline):
        assert req["run_id"]=="42" and deadline==180
        return {"noteri":"3"*64},dict(session_id="s",correlation_id="c",expires=180,run_id="42"),"test"
    monkeypatch.setattr(n,"approve_once",decision)
    monkeypatch.setattr(n,"access213",lambda *a,**kw:lambda path:{})
    monkeypatch.setattr(n,"ReservationSigner",lambda *args:object())
    def handler(**args):
        assert len(events)==1 and events[0]["run_id"]=="42" and events[0]["noteri"]=="3"*64
        policy=args["gateway"].load_policy(args["policy_path"])
        local=policy["validator213_954"]["approved_session"]
        assert local["run_id"]=="60" and local["session_id"]=="s"
        return args["gateway"]
    supervisor=SimpleNamespace(_peer213=peer,_frame213=frame,windows_validator213_once=handler)
    monkeypatch.setenv("CORRELATION_ID","owner-60")
    monkeypatch.setenv("GITHUB_SHA","a"*40)
    gw.enforce_session=lambda policy,sid,cwd,risk:dict(status="materialized",host="Noteri",
        correlation_id="owner-60",session_id="bad" if fault=="wrong_reservation" else sid,
        base_head="a"*40,worktree_head="b"*40 if fault=="wrong_revision" else "a"*40,base_status_count=0)
    gw.git_state=lambda *args:SimpleNamespace(head="a"*40,status_count=int(fault=="dirty"))
    owner=dict(session_id="owner",correlation_id="owner-60",operation=op,write=fault!="owner_readonly",run_id="99" if fault=="different_job" else "60",
               workflow_sha="a"*40,issued=100,expires=105 if fault=="expired" else 180)
    monkeypatch.setattr(n,"governed_owner213",lambda *args:owner)
    def run():return n.serve_approved_213(supervisor,object(),None,None,gw)
    if fault=="ok":
        scoped=run()
        with pytest.raises(SystemExit):scoped.load_policy(tmp_path.parent/"policy.json")
    else:
        with pytest.raises(SystemExit):run()
        assert not events


@pytest.mark.parametrize("cutoff,expected",[(None,"supported"),("2026-01-01T00:00:00Z","registration_blocked"),("2027-01-01T00:00:00Z","supported"),("bad","unverified")])
def test_registration_version(cutoff,expected):
    from datetime import datetime,timezone
    now=datetime(2026,12,31,tzinfo=timezone.utc)
    data=dict(runner_version="2.338.0",registration_deprecates_at=cutoff,runtime_deprecates_at=None)
    assert n.version_status(data,now)==expected
    assert n.version_status({},now)=="unverified"

@pytest.mark.parametrize("fault",["ok","wrong_run","wrong_session","wrong_sha","other_command","expired","extended","other_script"])
def test_explicit_owner_action(tmp_path,monkeypatch,fault):
    from types import SimpleNamespace
    monkeypatch.setattr(n.time,"time",lambda:100)
    command=[n.sys.executable,str(tmp_path/"scripts"/"noteri_policy213.py"),"--confirm",n.TRANSPORT["operation"]]
    if fault=="other_command":command[-1]="any"
    risk=SimpleNamespace(validate_action=lambda *a:command,validate_explicit_binding=lambda *a:dict(git_head="a"*40),
        sha256_file=lambda p:"abc",parse_utc=lambda x:SimpleNamespace(timestamp=lambda:x))
    action=dict(environment="dev",git_head="a"*40,script_sha256="bad" if fault=="other_script" else "abc",
        authorization_ref_sha256=n.hashlib.sha256(b"issue-42-write213-42-sid").hexdigest(),
        expires_at={"expired":100,"extended":401}.get(fault,399))
    def run():
        return n.validate_owner_action(risk,action,tmp_path,"43" if fault=="wrong_run" else "42",
            "b"*40 if fault=="wrong_sha" else "a"*40,"other" if fault=="wrong_session" else "sid")
    if fault=="ok":assert run()==(100,399)
    else:
        with pytest.raises(SystemExit):run()

@pytest.mark.parametrize("fault",["ok","replay","truncated","other_run"])
def test_window(monkeypatch,fault):
    import hashlib
    nonce=b"A"*32
    run=(42).to_bytes(8,"big")
    session=b"S"*32
    expected=b"PC24x7/213/lifetime/v1\0"+session+b"PAIR"+hashlib.sha256(nonce+run+bytes.fromhex(n.DESKTOP_SHA)).digest()
    def verify(msg,sig):
        n.check(msg==expected and sig==b"T"*64)
    monkeypatch.setattr(n,"check_live213",lambda rid,*args:n.check(rid=="42"))
    body=run+session+b"T"*64
    if fault=="other_run":body=(43).to_bytes(8,"big")+body[8:]
    if fault=="truncated":body=body[:-1]
    if fault=="replay":nonce=b"B"*32
    def check():return n.verify_window213(nonce,body,lambda path:{},verify)
    if fault=="ok":assert check()==hashlib.sha256(b"verified-only"+nonce+body).digest()
    else:
        with pytest.raises(SystemExit):check()

@pytest.mark.parametrize("fault",["ok","run","duplicate","order","closed","wrong_cert"])
def test_paired_transport(fault):
    import io,base64
    from types import SimpleNamespace
    payload=b'{"run_id":"42"}'
    if fault=="run":payload=b'{"run_id":"43"}'
    if fault=="duplicate":payload=b'{"run_id":"42","run_id":"42"}'
    proc=SimpleNamespace(stdout=io.BytesIO(base64.b64encode(payload)+b"\n"),stdin=io.BytesIO(),
                         poll=lambda:0 if fault=="closed" else None)
    stream=n.NoteriChannel213(proc,"42")
    def exchange():
        if fault=="wrong_cert":stream._peer213(stream,"wrong")
        if fault=="order":stream._frame213(stream,message={"test":True})
        assert stream._frame213(stream)=={"run_id":"42"}
        stream._frame213(stream,message={"result":"ok"})
        assert stream.phase==2 and base64.b64decode(proc.stdin.getvalue())==b'{"result":"ok"}'
    if fault=="ok":exchange()
    else:
        with pytest.raises(SystemExit):exchange()
        assert not proc.stdin.getvalue()

@pytest.mark.parametrize("state,rid,ok",[("offline",22,True),("online",22,False),("offline",21,False),("absent",None,False)])
def test_resume_only(state,rid,ok):
    audit=dict(github=state,validator_id=rid)
    assert n.target213(audit,dict(session_id="r022-test")) is ok
    assert n.target213(audit,dict(session_id="v213-test")) is (state=="absent")

@pytest.mark.parametrize("state,remaining,good", [("unavailable",260,True),("unverified",212,False),("runtime_blocked",260,False),("registration_blocked",260,False)])
def test_support_query(monkeypatch,state,remaining,good):
    results=iter([state,"supported"])
    monkeypatch.setattr(n,"access213",lambda *a,**kw:next(results))
    monkeypatch.setattr(n.time,"time",lambda:0)
    monkeypatch.setattr(n.time,"sleep",lambda t:None)
    assert n.supported213(remaining) is good
