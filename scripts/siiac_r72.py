"""R7.2 - resume linked transfer before handing the snapshot to R7.1."""
import sys, time, os, re
from pathlib import Path
from contextlib import closing
import pyodbc
sys.path.insert(0,str(Path(__file__).resolve().parent))
import siiac_r71 as lab
# 01 Parameters
lab.TAG="R7297"
lab.TASK="SIIAC-R7297"
SIZE=25000
MARKS=(100000,500000,975000)
VERSION=4707
LIMIT=540
check=lab.check
# 02 Processing
def log(*event):
    print("R72",*event,flush=True)

def version(r,c):
    return r.scalar(c,"EXEC ('SELECT MAX(version_id) FROM dbo.R6297_Changes') AT [R52_954]")

def last(r,c):
    return r.scalar(c,f"SELECT ISNULL(MAX(hi),0) FROM {r.T}packets")

def packet(r,c,p,hi,fault,seen):
    t=r.T
    check(version(r,c)==VERSION,"cut changed")
    r.execsql(c,f"CREATE TABLE #packet(seq int PRIMARY KEY,{r.D})")
    mid=p+(hi-p)//2
    def read(lo,end,inject):
        sql=f"SELECT seq,{r.F} FROM dbo.R6297_Base WHERE seq BETWEEN {lo} AND {end}"
        if inject:
            sql=f"/*SIIAC_R7297_{p}*/ SELECT seq,{r.F} FROM dbo.R6297_Base WHERE seq BETWEEN {lo} AND {lo+2499}; WAITFOR DELAY '00:01:20'; SELECT seq,{r.F} FROM dbo.R6297_Base WHERE seq BETWEEN {lo+2500} AND {end}"
        q=c.execute("INSERT #packet EXEC ('"+sql.replace("'","''")+"') AT [R52_954]")
        while q.nextset():pass
        q.close()
    read(p+1,mid,False)
    seen[0]=r.scalar(c,"SELECT COUNT(*) FROM #packet")
    check(seen[0]==mid-p,"partial")
    read(mid+1,hi,fault)
    check(not fault,"fault was not observed")
    check(version(r,c)==VERSION,"changed during packet")
    r.execsql(c,f"""SET NOCOUNT ON; SET XACT_ABORT ON;
IF (SELECT COUNT(*) FROM #packet)<>{hi-p} OR EXISTS(SELECT 1 FROM #packet WHERE seq<={p} OR seq>{hi} OR f01 IS NULL OR f01<>RIGHT('0000000'+CONVERT(varchar(7),seq),7)) THROW 52970,'invalid packet',1;
BEGIN TRAN;
IF ISNULL((SELECT MAX(hi) FROM {t}packets WITH(UPDLOCK,HOLDLOCK)),0)<>{p} THROW 52971,'stale packet',1;
INSERT {t}snapshot SELECT * FROM #packet;
INSERT {t}packets VALUES({p+1},{hi},{VERSION},SYSUTCDATETIME());
COMMIT;""")

def transfer(drill):
    r=lab.runtime()
    t=r.T
    started=time.monotonic()
    with closing(r.connect()) as owner:
        r.lock(owner)
        r.guard(owner)
        check(r.position(owner)==0,"processing already started")
        if not r.scalar(owner,"SELECT OBJECT_ID(?)",t+"packets"):
            r.execsql(owner,f"""SET XACT_ABORT ON; BEGIN TRAN;
CREATE TABLE {t}snapshot(seq int PRIMARY KEY,{r.D});
CREATE TABLE {t}packets(lo int UNIQUE,hi int PRIMARY KEY,cut bigint,instant datetime2);
CREATE TABLE {t}breaks(prior int,seen int,code int,instant datetime2);
COMMIT;""")
        while True:
            p=last(r,owner)
            if p==r.N:break
            hi=min(p+SIZE,r.N)
            attempts=0
            while last(r,owner)==p:
                check(time.monotonic()-started<LIMIT,"transfer timeout")
                fault=drill and p in MARKS and not r.scalar(owner,f"SELECT COUNT(*) FROM {t}breaks WHERE prior=? AND seen>0",p)
                seen=[0]
                try:
                    with closing(r.connect()) as c:
                        packet(r,c,p,hi,fault,seen)
                except pyodbc.Error as exc:
                    codes=set(map(int,re.findall(r"\((\d+)\)",str(exc))))&(r.TRANSIENT|{0,53,121,10053,7320,7330,7215})
                    codes.discard(0)
                    if not codes and not str(exc.args[0]).startswith(("08","HYT")):raise
                    if last(r,owner)==hi:break
                    check(last(r,owner)==p and not r.scalar(owner,f"SELECT COUNT(*) FROM {t}snapshot WHERE seq>?",p),"leak")
                    code=max(codes or {-1})
                    r.execsql(owner,f"INSERT {t}breaks VALUES(?,?,?,SYSUTCDATETIME())",p,seen[0],code)
                    log("lost",p,"partial",seen[0],"codes",sorted(codes))
                    attempts+=1
                    time.sleep(min(r.cfg["backoff_max"],2**min(attempts,6)))
            if attempts:log("resumed",p+1,hi)
        check(r.scalar(owner,f"SELECT COUNT(*) FROM {t}snapshot")==r.N,"missing base")
        for n in range(20):
            try:
                with closing(r.connect()) as c:
                    check(version(r,c)==VERSION,"cut")
                    r.execsql(c,r.delta_sql(0).split("SELECT * INTO #s")[0])
                    check(version(r,c)==VERSION and r.scalar(c,f"SELECT COUNT(*) FROM {t}stage WHERE prior=0 AND version_id<=4707")==4552,"changes")
                break
            except pyodbc.Error as err:
                if not (str(err.args[0]).startswith(("08","HYT")) or set(map(int,re.findall(r"\((\d+)\)",str(err))))&r.TRANSIENT):raise
                time.sleep(min(15,2**n))
        else:raise RuntimeError("delta timeout")
        audit_packets(r,owner,drill)
        r.execsql(owner,r.SQL.replace("CREATE PROCEDURE","ALTER PROCEDURE",1))
        actual=r.scalar(owner,"SELECT OBJECT_DEFINITION(OBJECT_ID(?))",r.P).replace(chr(13),"").strip()
        check(actual in (r.SQL.strip(),r.SQL.replace("CREATE PROCEDURE","ALTER PROCEDURE",1).strip()),"definition")
        r.modules[r.P]=actual
        r.validate(owner)
        check(r.scalar(owner,"SELECT command FROM msdb.dbo.sysjobsteps s JOIN msdb.dbo.sysjobs j ON j.job_id=s.job_id WHERE j.name=?",lab.TASK).replace(chr(13),"")==lab.sql_step(r),"agent drift")
        r.execsql(owner,f"UPDATE {t}control SET phase='RUN',deadline=DATEADD(second,2400,SYSUTCDATETIME()) WHERE id=1")
    with closing(r.connect()) as c:
        r.execsql(c,"EXEC msdb.dbo.sp_update_job @job_name=?,@enabled=1",lab.TASK)
    log("transferred",r.N,round(time.monotonic()-started,2))

def audit_packets(r,c,drill):
    t=r.T
    pos=0
    for lo,hi,cut in c.execute(f"SELECT lo,hi,cut FROM {t}packets ORDER BY hi"):
        check(lo==pos+1 and hi==min(pos+SIZE,r.N) and cut==VERSION,"range")
        pos=hi
    check(pos==r.N,"gap")
    for p in MARKS:
        hit=c.execute(f"SELECT b.prior,b.seen,b.code,k.lo,k.hi FROM {t}breaks b JOIN {t}packets k ON k.lo=b.prior+1 WHERE b.prior=? AND b.seen>0 AND b.instant<=k.instant",p).fetchone()
        if drill:check(hit is not None,"missing failure")
        if hit:log("proof",list(hit))
    log("packets",r.scalar(c,f"SELECT COUNT(*) FROM {t}packets"))

def main(mode):
    check(os.environ.get("COMPUTERNAME","").lower()==lab.HOST,"host")
    if mode in ("start","test"):
        lab.setup(False,transfer_fn=lambda:transfer(mode=="test"))
    elif mode in ("resume","retry_test"):transfer(mode=="retry_test")
    elif mode in ("verify","verify_test"):
        r=lab.runtime()
        with closing(r.connect()) as c:
            audit_packets(r,c,mode=="verify_test")
            for _ in range(55):
                if r.scalar(c,f"SELECT phase FROM {r.T}control")=="LOADED":break
                time.sleep(4)
        lab.finish()
    else:raise ValueError(mode)
if __name__=="__main__":main(sys.argv[1])
