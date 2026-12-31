"""Fixed DEV scope. Signed-in controller, exact separate validator and no service restart."""
import hashlib,json,os,re,socket,subprocess,sys,tempfile
from pathlib import Path
import noteri_gateway_refresh as m

ACTION="noteri.gateway.reconcile213.dev"
SCOPE="repo://noteri-runtime/environment/dev"
REF="repair/noteri42-far4025-rc3-13a41985"
ENV=os.environ
DIGEST=m.RECOVERY_FILES["recover_noteri_gateway_journal.py"]

def require(ok,code):
    if not ok:raise SystemExit(code)

def get(url):
    cli=Path(r"C:\Program Files\GitHub CLI\gh.exe")
    require(cli.resolve(strict=True)==cli and cli.is_file(),31)
    env={k:v for k,v in ENV.items() if k.upper() in ("USERPROFILE","SYSTEMROOT","WINDIR","LOCALAPPDATA","APPDATA","TEMP","TMP","SYSTEMDRIVE")}
    env.update(GH_HOST="github.com",GH_PROMPT_DISABLED="1",GIT_TERMINAL_PROMPT="0")
    result=subprocess.run([str(cli),"api","--method","GET",url],capture_output=True,stdin=subprocess.DEVNULL,env=env,timeout=15)
    require(result.returncode==0,32)
    return json.loads(result.stdout)

def candidate(tmp,base):
    scripts=tmp/"scripts"
    scripts.mkdir()
    def git(*args):
        return subprocess.run(["git","-C",str(base),*args],check=True,timeout=15,capture_output=True).stdout
    require(git("rev-parse","HEAD").decode().strip()==m.RECOVERY_REV,33)
    for name in m.RECOVERY_FILES:
        raw=git("cat-file","blob",m.RECOVERY_REV+":scripts/"+name)
        require(hashlib.sha256(raw).hexdigest()==m.RECOVERY_FILES[name],34)
        (scripts/name).write_bytes(raw)
    m.verify_recovery_files(tmp)
    sys.path.insert(0,str(scripts))
    import recover_noteri_gateway_journal as rec
    for mod in (rec,rec.bootstrap,rec.updater,rec.updater.bootstrap):
        require(Path(mod.__file__).resolve().parent==scripts,35)
    require(rec.BINDING_213==m.RECOVERY_BINDING and rec.SOURCE_213==m.RULES_COMMIT,36)
    return rec

def inspect(rec):
    root=rec.qualified_root_213(m.INSTALL_ROOT)
    with rec.ExistingUpdateLock(root/"update.lock"):
        journal=root/"update-transaction.json"
        receipt,sha=rec._strict_json(root/"update-receipt.json")
        require(sha==rec.RECONCILED_213[0] and rec.TRANSACTION_ID.fullmatch(receipt["transaction_id"]),37)
        archive=Path(receipt["backup_dir"])/("recovered-update-transaction-"+receipt["transaction_id"]+".json")
        rec._confined(root,archive,"TX213_BACKUP")
        live=rec._lexists(journal)
        require(live!=rec._lexists(archive),38)
        current=journal if live else archive
        evidence=rec._inspect_213(root,current)
        require(rec._inspect_213(root,current)==evidence and Path(evidence.archive)==archive,39)
        return live,evidence


def read_supervisor(work):
    import noteri_watchdog_transactional_upgrade as watchdog
    class ReadOnlyTask(watchdog.WindowsAdapter):
        def _task(self):
            from types import SimpleNamespace
            ps=Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            cmd=r"""
$ErrorActionPreference='Stop'
$s=New-Object -ComObject Schedule.Service
$s.Connect()
$t=$s.GetFolder('\Automation').GetTask('ReqSysNoteriControlPlaneWatchdog')
[Console]::Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($t.Xml)))
"""
            import base64
            out=subprocess.run([str(ps),"-NoProfile","-NonInteractive","-Command",cmd],
                stdin=subprocess.DEVNULL,capture_output=True,check=True,timeout=15)
            return SimpleNamespace(Xml=base64.b64decode(out.stdout.strip(),validate=True).decode("utf8"))
    adapter=ReadOnlyTask(work)
    print("ARCHIVE213 admin="+str(adapter.launcher.is_admin()),flush=True)
    snap=adapter.inspect()
    import ctypes,xml.etree.ElementTree as ET
    sid=ctypes.c_ulong()
    if not ctypes.windll.kernel32.ProcessIdToSessionId(os.getpid(),ctypes.byref(sid)): raise SystemExit(55)
    console=ctypes.windll.kernel32.WTSGetActiveConsoleSessionId()
    exe=Path(ET.fromstring(snap.task_xml.decode()).findtext(".//{*}Exec/{*}Command"))
    print("ARCHIVE213 interactive="+str(sid.value>0 and sid.value==console)+" session0="+str(not sid.value)+" task_python="+str(exe.is_file())+" same_python="+str(exe==Path(sys.executable)),flush=True)
    print("ARCHIVE213 digest="+snap.release_digest,flush=True)
    same=snap.release_digest==watchdog._hash(adapter.source.read_bytes())
    print("ARCHIVE213 supervisor="+snap.source_sha+" matches="+str(same),flush=True)

    return snap,exe,sid.value>0 and sid.value==console

def elevate(work,head,corr,check):
    import ctypes,time,secrets,base64
    from ctypes import wintypes
    import noteri_watchdog_transactional_upgrade as wd
    snap,exe,console=read_supervisor(work)
    old="d191e2a645717a6c4ebbfdf0ed8c35e26f1a0711"
    prev="98903a22246c90f1f68d8ce99d063bffe1946cbb9babf8ca7f822390e5631107"
    require(console and snap.source_sha==old and snap.release_digest==prev,61)
    require(exe.is_absolute() and exe.name.lower() in ("python.exe","pythonw.exe") and exe.is_file(),62)
    require(subprocess.run([str(exe),"-IB","-c","import win32com.client"],capture_output=True,timeout=12).returncode==0,63)
    files={}
    for name in ("noteri_control_plane_watchdog","noteri_control_plane_watchdog_uac_launcher","noteri_watchdog_transactional_upgrade"):
        path="scripts/"+name+".py"
        blob=subprocess.check_output(["git","-C",str(work),"cat-file","blob",head+":"+path])
        data=(work/path).read_bytes()
        require(data.replace(b"\r\n",b"\n")==blob.replace(b"\r\n",b"\n"),64)
        files[name]=hashlib.sha256(data).hexdigest()
    req=[old,prev,head,files["noteri_control_plane_watchdog"],corr]
    check()
    k=ctypes.WinDLL("kernel32",use_last_error=True)
    k.CreateEventW.restype=wintypes.HANDLE
    k.CreateEventW.argtypes=[ctypes.c_void_p,wintypes.BOOL,wintypes.BOOL,wintypes.LPCWSTR]
    k.SetEvent.argtypes=[wintypes.HANDLE]
    k.CloseHandle.argtypes=[wintypes.HANDLE]
    k.WaitForSingleObject.argtypes=[wintypes.HANDLE,wintypes.DWORD]
    nonce="Local\\Noteri42_"+secrets.token_hex(24)
    events=[]
    try:
        for suffix in ("ready","grant"):
            h=k.CreateEventW(None,True,False,nonce+suffix)
            require(h and ctypes.get_last_error()!=183,65)
            events.append(h)
        payload=repr((str(work),files,req,nonce,time.time()+145,str(Path.home())))
        child="root,files,req,nonce,until,home="+payload+"\n"+r"""
import sys,os,time,hashlib,types,ctypes,win32event,win32api
from pathlib import Path
def need(ok,n):
    if not ok:sys.exit(n)
need(ctypes.windll.shell32.IsUserAnAdmin() and str(Path.home())==home,71)
os.environ["PATH"]=r"C:\Program Files\Git\cmd;C:\Windows\System32;C:\Windows"
root=Path(root)
for name,digest in files.items():
    p=root/"scripts"/(name+".py")
    data=p.read_bytes()
    need(hashlib.sha256(data).hexdigest()==digest,72)
    mod=types.ModuleType(name)
    mod.__file__=str(p)
    sys.modules[name]=mod
    exec(compile(data,str(p),"exec"),mod.__dict__)
import noteri_watchdog_transactional_upgrade as wd
request=wd.Request(*req)
def verify(item):
    need(item==request and time.time()<until,73)
    grant=win32event.OpenEvent(0x100000,False,nonce+"grant")
    ready=win32event.OpenEvent(2,False,nonce+"ready")
    win32event.SetEvent(ready)
    return win32event.WaitForSingleObject(grant,30000)==0 and time.time()<until
try:
    result=wd.governed_launch(root,request,verify)
    need(result.get("installation_verified") is True,74)
except Exception as exc:
    import traceback
    reason=exc.__cause__ if str(exc).startswith("UPGRADE_FAILED_ROLLED_BACK;") and exc.__cause__ else exc
    frame=traceback.extract_tb(reason.__traceback__)[-1]
    sys.exit(1000+frame.lineno)
"""
        code=base64.b64encode(child.encode()).decode()
        args=subprocess.list2cmdline(["-IB","-c","import base64;exec(base64.b64decode('"+code+"'))"])
        ps=Path(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        env=dict(os.environ,NOTERI_EXE=str(exe),NOTERI_ARGS=args)
        cmd="$ErrorActionPreference='Stop';$p=Start-Process -Verb RunAs -FilePath $env:NOTERI_EXE -ArgumentList $env:NOTERI_ARGS -WorkingDirectory 'C:\\Windows\\System32' -Wait -PassThru;exit $p.ExitCode"
        p=subprocess.Popen([str(ps),"-NoProfile","-NonInteractive","-Command",cmd],env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        end=time.monotonic()+110
        while time.monotonic()<end:
            if p.poll() is not None:raise SystemExit(2000+abs(p.returncode)%5000)
            if k.WaitForSingleObject(events[0],500)==0:break
        else:raise SystemExit(66)
        check()
        require(k.SetEvent(events[1]),67)
        rc=p.wait(timeout=75)
        if rc:raise SystemExit(2000+abs(rc)%5000)
        after,_,_=read_supervisor(work)
        require(after.source_sha==head and after.release_digest==req[3],68)
    finally:
        for h in events:k.CloseHandle(h)


def run():
    require(os.name=="nt" and socket.gethostname().casefold()=="noteri" and ENV["RUNNER_NAME"]=="Noteri-runtime"
        and ENV["GITHUB_REPOSITORY"]==m.EXPECTED_WORKFLOW_REPOSITORY and ENV["GITHUB_REF"]=="refs/heads/"+REF
        and ENV["GITHUB_ACTOR"]==ENV["GITHUB_TRIGGERING_ACTOR"]=="ericson-j-santos"
        and ENV["GITHUB_EVENT_NAME"]=="workflow_dispatch" and ENV["GITHUB_RUN_ATTEMPT"]=="1",40)
    head=ENV["GITHUB_SHA"]
    require(head==ENV["EXPECTED_WORKFLOW_SHA"]==ENV["GITHUB_WORKFLOW_SHA"] and ENV["EXPECTED_RULES_SHA"]==m.RULES_COMMIT,41)
    repo=m.EXPECTED_WORKFLOW_REPOSITORY
    rid=int(ENV["GITHUB_RUN_ID"])
    sid=ENV["SESSION_ID"]
    corr=ENV["CORRELATION_ID"]
    require(corr=="noteri-archive213-"+str(rid)+"-1",42)
    work=Path(__file__).resolve().parents[1]
    root=Path(ENV["GITHUB_WORKSPACE"])
    rules=root/"_rules"
    sys.path.insert(0,str(rules/"scripts"))
    import command_gateway as cg,owner_risk3_gateway as risk
    for module in (cg,risk):
        require(Path(module.__file__).resolve().parent==rules/"scripts",43)
    policy=cg.load_policy(rules/"config"/"command-gateway.policy.json")
    def session():
        r=cg.enforce_session(policy,sid,work,risk=2)
        require(r["base_head"]==r["worktree_head"]==head and r["correlation_id"]==corr and r["session_id"]==sid
            and r["host"].casefold()=="noteri" and r["status"]=="materialized" and Path(r["reserved_worktree"]).resolve()==work,44)
    session()
    with tempfile.TemporaryDirectory() as directory:
        rec=candidate(Path(directory).resolve(),root/"_candidate")
        live,evidence=inspect(rec)
        tid=evidence.transaction_id
        if sys.argv[1:]==["--readback"]:
            print("ARCHIVE213 journal="+("present" if live else "archived")+" files=7 binding=39cb29a9")
            read_supervisor(work)
            return
        upgrade=sys.argv[1:2]==["--upgrade-only"]
        if upgrade:
            require(not live and ENV.get("MODE")=="supervisor213",60)
        require(len(sys.argv)==3 and (upgrade or sys.argv[1]=="--apply-213") and re.fullmatch("[0-9]{1,18}",sys.argv[2]),46)
        validation=int(sys.argv[2])
        scope=(repo,head,rid,1,m.RECOVERY_REV,m.RECOVERY_BINDING)
        action_id="noteri.gateway.supervisor213.dev" if upgrade else ACTION
        def authorized(**kw):
            expected=dict(action="upgrade-supervisor-213" if upgrade else "archive-journal-213",host="Noteri",session_id=sid,repository=repo,source_sha=head,
                run_id=rid,attempt=1,recovery_revision=m.RECOVERY_REV,binding=m.RECOVERY_BINDING,recovery_digest=DIGEST,
                transaction_id=tid,validation_run=validation,validator_id=22)
            require(kw==expected,47)
            session()
            a=risk.load_local_config(risk.default_config_path())["actions"][action_id]
            command=risk.validate_action(action_id,SCOPE,a)
            ref=f"issue-42-archive213-{rid}-{sid}-{validation}-{m.RECOVERY_BINDING}"
            if upgrade:ref=ref.replace("issue-42-archive213-","issue-42-supervisor213-")
            require(a["environment"]=="dev" and risk.validate_explicit_binding(a,work)["git_head"]==head
                and command==[sys.executable,str(Path(__file__).resolve()),sys.argv[1],str(validation)]
                and a["authorization_ref_sha256"]==hashlib.sha256(ref.encode()).hexdigest()
                and a["script_sha256"]==risk.sha256_file(Path(__file__)),48)
            return True
        auth=m.RecoveryAuthority213(cg,policy,sid,work,get,validation,22,authorized)
        require(auth.verify_independent_run(*scope),49)
        if upgrade:
            def check():
                require(inspect(rec)==(False,evidence) and auth.verify_session_grant(*scope,DIGEST,tid,action="upgrade-supervisor-213"),69)
            release=root/"_release42"
            pin="0ffc674c005ab9118668ab7ae55955b047c15d54"
            require(subprocess.check_output(["git","-C",str(release),"rev-parse","HEAD"]).decode().strip()==pin,81)
            for name in ("noteri_control_plane_watchdog","noteri_control_plane_watchdog_uac_launcher","noteri_watchdog_transactional_upgrade"):
                path="scripts/"+name+".py"
                require((work/path).read_bytes().replace(b"\r\n",b"\n")== (release/path).read_bytes().replace(b"\r\n",b"\n"),82)
            elevate(release,pin,corr,check)
            return
        if live:
            result=m.governed_recovery_213(repo,head,rid,1,rec,auth)
            require(result["recovery_archive_present"] and not result["journal_present"]
                    and not result["managed_runtime_changed"] and result["transaction_id"]==tid,50)
        require(inspect(rec)==(False,evidence),51)
        import noteri_watchdog_transactional_upgrade as watchdog
        adapter=watchdog.WindowsAdapter(work)
        snap=adapter.inspect()
        digest=watchdog._hash(adapter.source.read_bytes())
        if snap.release_digest==digest:return
        require(adapter.launcher.is_admin(),52)
        req=watchdog.Request(snap.source_sha,snap.release_digest,head,digest,corr)
        def upgrade_grant(item):
            return (item==req and inspect(rec)==(False,evidence)
                    and auth.verify_session_grant(*scope,DIGEST,tid))
        watchdog.governed_launch(work,req,upgrade_grant)
        after=adapter.inspect()
        require(after.source_sha==head and after.release_digest==digest,53)

if __name__=="__main__":
    try:run()
    except Exception as exc:
        reason=str(exc)
        if not re.fullmatch("[A-Z_0-9]{3,55}",reason):reason=type(exc).__name__
        print("ARCHIVE213 blocked="+reason,flush=True)
        import traceback
        frame=traceback.extract_tb(exc.__traceback__)[-1]
        modules=["noteri_archive213","noteri_gateway_refresh","recover_noteri_gateway_journal","noteri_watchdog_transactional_upgrade","owner_risk3_gateway"]
        name=Path(frame.filename).stem
        sys.exit((modules.index(name)+1)*10000+frame.lineno if name in modules else 54)
