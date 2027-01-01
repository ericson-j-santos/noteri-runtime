"""R7.0, ensaio fisico #97. Apenas em espaco novo no laboratorio."""
import os, sys, time, json, subprocess, socket, re, pyodbc
from pathlib import Path
from contextlib import closing
# 01 Parametros
profile=dict(tag="R7097Physical",retry_seconds=2400)
cuts={100000:60,250000:300,400000:900,600000:0}
stop_at=800000
remote=("DESKTOP-PDQK954",49797)
# 02 Processamento
role=sys.argv[1]
path=Path(os.environ["RUNNER_TEMP"])/"R7097Physical.json"
if role=="watch":path.write_text(json.dumps(profile))
sys.argv=["siiac_r7.py","run","--config",str(path)]
sys.path.insert(0,str(Path(__file__).resolve().parent))
import siiac_r7 as r
check,log=r.check,r.log
check(r.cfg["tag"]==profile["tag"] and os.getenv("GITHUB_REPOSITORY")=="ericson-j-santos/noteri-runtime","scope")
# Apenas a instrumentacao de teste delimita os lotes e sinaliza a leitura ao 954.

extra="".join(f" IF @last<{p} AND @hi>{p} SET @hi={p};\n" for p in cuts)
r.SQL=r.SQL.replace(" SET @n=@hi-@last;",extra+" SET @n=@hi-@last;").replace(" SET @t=SYSUTCDATETIME();"," IF SESSION_CONTEXT(N'R70D') IS NOT NULL SET @q=CONCAT('/*R70D',CONVERT(int,SESSION_CONTEXT(N'R70D')),'*/ WAITFOR DELAY ''00:01:15''; ',@q);\n SET @t=SYSUTCDATETIME();")
r.modules[r.P]=r.SQL
raw=r.execsql
done=set()
fallback=set()
def batch(c,q,*params):
    if q!=f"EXEC {r.P} ?":return raw(c,q,*params)
    p=params[0]
    if p not in cuts or p in done:return raw(c,q,*params)
    d=cuts[p]
    with socket.create_connection(remote,timeout=5):pass
    raw(c,f"EXEC sys.sp_set_session_context @key=N'R70D',@value={d}")
    start=time.monotonic()
    try:raw(c,q,p)
    except pyodbc.Error as err:
        original=err
        log(interrupted=p,seconds=d,state=err.args[0],codes=re.findall(r"\((\d+)\)",str(err)))
    else:raise RuntimeError("missed fault")
    with closing(r.connect()) as obs:
        check(r.position(obs)==p,"checkpoint changed")
        fails=0
        while True:
            check(time.monotonic()-start<d+235,"outage timeout")
            try:
                with socket.create_connection(remote,timeout=2):pass
                if time.monotonic()-start>=d:break
            except OSError:fails+=1
            time.sleep(2)
        check(not d or fails>0,"no outage")
        check(r.position(obs)==p,"gap")
        log(reconnected=p,unreachable=fails,elapsed=round(time.monotonic()-start,2))
    done.add(p)
    raise original
def supervise():
    r.execsql=batch
    while True:
        try:r.run();break
        except pyodbc.Error:
            if not done:raise
            with closing(r.connect()) as c:
                p=r.position(c)
                if p not in done or p in fallback:raise
                fallback.add(p)
                log(supervisor_retry=p)
def watch():
    with closing(r.connect()) as c:
        r.lock(c)
        r.guard(c)
        r.install(c)
        check(r.position(c)==0,"profile occupied")
    cmd=[sys.executable,"-I","-B",__file__,"supervisor"]
    child=subprocess.Popen(cmd)
    try:
        with closing(r.connect()) as c:
            killed=False
            while child.poll() is None:
                if r.position(c)>=stop_at:
                    check(r.scalar(c,f"SELECT TOP 1 pid FROM {r.T}batch ORDER BY hi DESC")==child.pid,"pid")
                    child.kill()
                    killed=True
                    child.wait(30)
                    break
                time.sleep(.3)
            check(killed and child.returncode not in (0,None),"stop")
            time.sleep(2)
            r.lock(c)
            p=r.position(c)
            check(stop_at<=p<r.N,"supervisor point")
            log(stopped=child.pid,checkpoint=p)
    finally:
        if child.poll() is None:child.kill();child.wait()
    child=subprocess.Popen(cmd)
    log(replacement=child.pid)
    check(child.wait()==0,"restart")
    with closing(r.connect()) as c:
        check(r.scalar(c,f"SELECT pid FROM {r.T}batch WHERE lo=?",p+1)==child.pid,"wrong successor")
        for x in cuts:
            row=c.execute(f"SELECT a.hi,b.lo,b.hi,DATEDIFF(second,a.instant,b.instant) FROM {r.T}batch a JOIN {r.T}batch b ON b.lo=a.hi+1 WHERE a.hi=?",x).fetchone()
            check(row and row[3]>=cuts[x],"duration")
            log(recovery=list(row))
        r.status(c)
        n=r.scalar(c,f"SELECT COUNT(*) FROM {r.T}batch")
    r.run()
    with closing(r.connect()) as c:
        check(n==r.scalar(c,f"SELECT COUNT(*) FROM {r.T}batch"),"replay")
        log(replay=n)
if role=="watch":watch()
elif role=="supervisor":supervise()
elif role=="verify":
    with closing(r.connect()) as c:
        r.lock(c)
        r.guard(c)
        r.validate(c)
        r.verify(c)
        log(active=list(c.execute(f"SELECT COUNT(*),COUNT(DISTINCT f01) FROM {r.T}contracts WHERE active=1").fetchone()))
else:raise ValueError(role)
