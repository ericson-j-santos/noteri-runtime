"""R7.0 | SIIAC | homologação isolada. Python 3 + pyodbc + ODBC 18."""
import argparse, hashlib, json, os, re, sys, time, subprocess
from contextlib import closing
from pathlib import Path

# 01 Parâmetros. Outro perfil pode ser passado com --config arquivo.json.
DEFAULT = dict(
    host="Noteri",
    database="SIIAC_Lab_Dest",
    tag="R7097",
    link="R52_954",
    snapshot="R6297_Base",
    changes="R6297_Changes",
    total=1000000,
    start="20261101",
    end="20261201",
    extra_date="20250101",
    levels=[1000,5000,10000,25000],
    memory_mb=1024,
    max_log_pct=85,
    reserve_mb=32,
    bytes_per_row=2048,
    fixed_ms=250,
    ms_per_1000=150,
    stable_batches=2,
    max_changes=25000,
    timeout=150,
    retry_seconds=2400,
    restart_limit=3,
    restart_delay=3,
    backoff_max=15,
    deadlock_attempts=3,
    fault_at=100000,
    expected_version=4707,
    expected=[["p1",1010000,"d14fa8c79e96e5bab3266a26c4b2fb2f9a3a6385c812a5c5c1c58209fc19caa8"],["p2",1000000,"e19e4bc0fdbd8555116749f5d762023a980ef79aff7169e6cce76893549bd9d9"],["c",655627,"7560be62f9dadba21900fdc90a6b338c6a6a9672b22637266580b8a5ac06a209"],["m",1500000,"93977f976af615ca05f0bc5289084dfff2946554882cbdff3425346d330cb586"],["a",200000,"feed27cbdd96ef531baed789782c965a9224ec71e170b2ce17224e8408e52a36"]]
)
FIELDS="f01,f02,f03,f04,f05,f07,f08,f10,f11,f14,f16,f17,f18".split(",")
TRANSIENT={64,233,596,1205,1222,10054,10060,10061,7303,7399,7412,51212}
# 02 Processamento
def check(ok,msg):
    if not ok:
        raise RuntimeError(msg)

def log(**kw):
    print("R70",json.dumps(kw,default=str),flush=True)

parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument("mode",choices=["install","run","status","verify","regress","worker","supervisor"])
parser.add_argument("--config")
parser.add_argument("--deadline",type=float,help=argparse.SUPPRESS)
args=parser.parse_args()
cfg=DEFAULT.copy()
if args.config:
    custom=json.loads(Path(args.config).read_text(encoding="utf-8-sig"))
    check(custom.keys()<=cfg.keys(),"unknown parameter")
    cfg.update(custom)
for key in ("tag","link","snapshot","changes","database"):
    check(re.fullmatch("[A-Za-z][A-Za-z0-9_]{0,55}",cfg[key]),key)
check(cfg["database"].startswith("SIIAC_Lab_") and cfg["tag"].startswith("R7"),"lab only")
for key,value in DEFAULT.items():
    if type(value)==int: check(type(cfg[key])==int and 0<cfg[key]<2147483647,key)
for key in ("start","end","extra_date"):check(re.fullmatch("[0-9]{8}",cfg[key]),key)
levels=cfg["levels"]
check(len(levels)==4 and all(type(x)==int and 0<x<=25000 for x in levels) and sorted(set(levels))==levels,"levels")
check(cfg["start"]<cfg["end"] and 20<=cfg["max_log_pct"]<=95 and cfg["total"]<=9999999,"limits")
T="dbo."+cfg["tag"]+"_"
P="dbo.SIIAC2_exec_carga_lote_"+cfg["tag"]
F=",".join(FIELDS)
D=",".join(f+" "+dict(f02="date",f10="bit",f11="bit").get(f,"nvarchar(256)") for f in FIELDS)
cols=",".join("s."+x for x in FIELDS)
assign=",".join(x+"=s."+x for x in FIELDS)
L=cfg["link"]
N=cfg["total"]
check(cfg["restart_limit"]<=10 and cfg["restart_delay"]<=60,"restart limits")
def signature(seconds):
    data={k:v for k,v in cfg.items() if k not in ("expected","expected_version","restart_limit","restart_delay")}
    data["retry_seconds"]=seconds
    return hashlib.sha256(json.dumps(data,sort_keys=True).encode()).hexdigest()
stamp=signature(cfg["retry_seconds"])
accepted={stamp}
if cfg["retry_seconds"]==2400:
    accepted.add(signature(1200))
def connect():
    import pyodbc
    check(os.getenv("COMPUTERNAME","").casefold()==cfg["host"].casefold(),"wrong host")
    pyodbc.pooling=False
    c=pyodbc.connect("DRIVER={ODBC Driver 18 for SQL Server};SERVER=lpc:.;Trusted_Connection=yes;Encrypt=yes;TrustServerCertificate=yes;APP=SIIAC_R70;DATABASE="+cfg["database"],autocommit=True,timeout=15)
    c.timeout=cfg["timeout"]
    return c

def scalar(c,q,*a):
    return c.execute(q,*a).fetchval()

def execsql(c,q,*a):
    c.execute(q,*a).close()

def lock(c):
    check(scalar(c,"SET NOCOUNT ON; DECLARE @r int; EXEC @r=sys.sp_getapplock @Resource=?,@LockMode='Exclusive',@LockOwner='Session',@LockTimeout=0; SELECT @r",T+"writer")>=0,"already running")

def guard(c):
    check(scalar(c,"SELECT COUNT(*) FROM sys.servers WHERE name=? AND is_rpc_out_enabled=1 AND is_remote_proc_transaction_promotion_enabled=0 AND provider_string LIKE '%Encrypt=Strict;ServerCertificate=%'",L)==1,"remote certificate or RPC")
    check(scalar(c,"SELECT MIN(available_bytes)/1048576 FROM sys.database_files f CROSS APPLY sys.dm_os_volume_stats(DB_ID(),f.file_id)")>=3072,"space")

a,b,d,e=levels
# O mesmo lote confirma linhas e marco. A leitura remota precede a transação local.
SQL=f"""CREATE PROCEDURE {P} @prior int,@fault bit=0 AS
BEGIN
 SET NOCOUNT ON; SET XACT_ABORT ON;
 IF DB_NAME()<>'{cfg['database']}' OR @@TRANCOUNT<>0 OR @prior IS NULL OR @prior<0 THROW 52701,'scope',1;
 DECLARE @last int=0,@size int={e},@ok int=0,@n int,@hi int,@ms int,@low int,@mem bigint,@pct float,@next int,@rc int,@reason int,@t datetime2,@q nvarchar(2000);
 SELECT TOP(1) @last=hi,@size=nxt,@ok=stable FROM {T}batch ORDER BY hi DESC;
 IF @prior<@last OR @last={N} RETURN;
 IF @prior<>@last THROW 52702,'gap',1;
 SET @hi=IIF(@last+@size>{N},{N},@last+@size);
 IF @last<{cfg['fault_at']} AND @hi>{cfg['fault_at']} SET @hi={cfg['fault_at']};
 SET @n=@hi-@last;
 DECLARE @need bigint=CAST({cfg['reserve_mb']} AS bigint)*1048576+CAST({cfg['bytes_per_row']} AS bigint)*@n;
 IF NOT EXISTS(SELECT 1 FROM sys.dm_db_log_space_usage WHERE (used_log_space_in_bytes+@need)*100<=total_log_size_in_bytes*{cfg['max_log_pct']}) THROW 51212,'log',1;
 CREATE TABLE #r(seq int PRIMARY KEY,{D});
 SET @q=CONCAT('SELECT seq,{F} FROM dbo.{cfg['snapshot']} WHERE seq BETWEEN ',@last+1,' AND ',@hi);
 SET @t=SYSUTCDATETIME();
 INSERT #r EXEC (@q) AT [{L}];
 SET @ms=DATEDIFF(ms,@t,SYSUTCDATETIME());
 IF (SELECT COUNT(*) FROM #r WHERE seq>@last AND seq<=@hi AND f01=RIGHT('0000000'+CONVERT(varchar(7),seq),7) AND f02>='{cfg['start']}' AND f02<'{cfg['end']}')<>@n OR (SELECT COUNT(*) FROM #r)<>@n THROW 52703,'source',1;
 BEGIN TRY
 BEGIN TRAN;
 EXEC @rc=sys.sp_getapplock @Resource='{T}commit',@LockMode='Exclusive',@LockOwner='Transaction',@LockTimeout=5000;
 IF @rc<0 THROW 52704,'lock',1;
 IF ISNULL((SELECT MAX(hi) FROM {T}batch),0)<>@last THROW 52705,'stale',1;
 IF NOT EXISTS(SELECT 1 FROM sys.dm_db_log_space_usage WHERE (used_log_space_in_bytes+@need)*100<=total_log_size_in_bytes*{cfg['max_log_pct']}) THROW 51212,'log',1;
 INSERT {T}contracts SELECT seq,0,1,{F} FROM #r;
 SELECT @mem=available_physical_memory_kb/1024,@low=system_low_memory_signal_state FROM sys.dm_os_sys_memory;
 SELECT @pct=used_log_space_in_percent FROM sys.dm_db_log_space_usage;
 IF @pct IS NULL OR @mem IS NULL OR @low IS NULL THROW 52706,'telemetry',1;
 DECLARE @budget bigint={cfg['fixed_ms']}+CAST({cfg['ms_per_1000']} AS bigint)*@n/1000;
 SET @reason=IIF(@low=1 OR @mem<{cfg['memory_mb']},1,0)+IIF(@pct>={cfg['max_log_pct']}-8,2,0)+IIF(@ms>=@budget,4,0);
 SET @ok=IIF(@reason=0 AND @ms<=@budget*.8 AND @pct<={cfg['max_log_pct']}-12 AND @mem>={cfg['memory_mb']}*1.1,@ok+1,0);
 SET @next=CASE WHEN @reason<>0 THEN CASE @size WHEN {e} THEN {d} WHEN {d} THEN {b} ELSE {a} END
 WHEN @ok>={cfg['stable_batches']} THEN CASE @size WHEN {a} THEN {b} WHEN {b} THEN {d} ELSE {e} END ELSE @size END;
 INSERT {T}batch VALUES(@last+1,@hi,@size,@next,IIF(@ok>={cfg['stable_batches']},0,@ok),@reason,@ms,@mem,@pct,HOST_ID(),SYSUTCDATETIME());
 IF @fault=1 THROW 52707,'rollback drill',1;
 COMMIT;
 END TRY
 BEGIN CATCH
 IF XACT_STATE()<>0 ROLLBACK;
 INSERT {T}audit VALUES(@prior,ERROR_NUMBER(),SYSUTCDATETIME());
 THROW;
 END CATCH
END"""


views={
"p1":("v.f01,CASE WHEN r.j=2 THEN CONVERT(date,'"+cfg["extra_date"]+"',112) ELSE v.f02 END AS f02,v.f03,v.f04,v.f05,v.f07,v.f08,v.f14,v.f10,v.f11","r.j=1 OR (r.j=2 AND v.seq%100=0)"),
"p2":("v.f01,v.f17,v.f18","r.j=1"),
"c":("v.f01,v.f16","r.j=1 AND v.f16 IS NOT NULL"),
"m":("v.f01,v.f03,v.f04,v.f05,v.f10,v.f11","v.seq%2=0"),
"a":("v.f01","r.j=1 AND v.seq%5=0")}
modules={P:SQL}
for name,(projection,predicate) in views.items():
    modules[T+name]=f"""CREATE VIEW {T}{name} AS SELECT {projection},r.j AS occ
 FROM {T}contracts v CROSS JOIN (VALUES(1),(2),(3)) r(j)
 WHERE v.active=1 AND v.f02>='{cfg['start']}' AND v.f02<'{cfg['end']}' AND ({predicate})"""

def validate(c):
    check(scalar(c,f"SELECT signature FROM {T}settings") in accepted,"profile drift")
    for k,v in modules.items():
        check((scalar(c,"SELECT OBJECT_DEFINITION(OBJECT_ID(?))",k) or "").replace(chr(13),"").strip()==v.strip(),"module drift "+k)

def install(c):
    if not scalar(c,"SELECT OBJECT_ID(?)",T+"settings"):
        execsql(c,f"""SET XACT_ABORT ON; BEGIN TRAN;
CREATE TABLE {T}settings(signature char(64) PRIMARY KEY);
INSERT {T}settings VALUES('{stamp}');
CREATE TABLE {T}contracts(seq int PRIMARY KEY,ver bigint NOT NULL,active bit NOT NULL,{D});
CREATE TABLE {T}batch(lo int UNIQUE,hi int PRIMARY KEY,requested int,nxt int,stable int,reason int,ms int,mem bigint,logpct decimal(7,3),pid int,instant datetime2);
CREATE TABLE {T}audit(prior int,code int,instant datetime2);
CREATE TABLE {T}cuts(id bigint PRIMARY KEY,keys_n int,instant datetime2);
CREATE TABLE {T}stage(prior bigint,dirty int,version_id bigint NOT NULL,events bigint,seq int,{D},PRIMARY KEY(prior,dirty));""")
        for v in modules.values():execsql(c,v)
        validate(c)
        execsql(c,"COMMIT")
    validate(c)
    log(installed=stamp)

def position(c):
    return scalar(c,f"SELECT ISNULL(MAX(hi),0) FROM {T}batch")

def version(c):
    return scalar(c,f"SELECT ISNULL(MAX(id),0) FROM {T}cuts")

def delta(c):
    p=version(c)
    execsql(c,delta_sql(p))
    return version(c)!=p

def delta_sql(p):
    limit=cfg["max_changes"]
    return f"""SET NOCOUNT ON; SET XACT_ABORT ON;
IF NOT EXISTS(SELECT 1 FROM {T}stage WHERE prior={p})
 INSERT {T}stage EXEC ('SET TRANSACTION ISOLATION LEVEL SERIALIZABLE; SELECT TOP ({limit+1}) {p},dirty,version_id,events,seq,{F} FROM dbo.{cfg['changes']} WHERE version_id>{p}') AT [{L}];
SELECT * INTO #s FROM {T}stage WHERE prior={p};
DECLARE @n int=(SELECT COUNT(*) FROM #s);
IF @n>{limit} OR EXISTS(SELECT 1 FROM #s WHERE dirty<=0 OR version_id<={p} OR (seq IS NOT NULL AND (seq<>dirty OR f01 IS NULL OR f01<>RIGHT('0000000'+CONVERT(varchar(7),seq),7)))) THROW 52708,'delta',1;
IF @n>0
BEGIN
 IF NOT EXISTS(SELECT 1 FROM sys.dm_db_log_space_usage WHERE (used_log_space_in_bytes+{cfg['reserve_mb']}*1048576+CAST(@n AS bigint)*{cfg['bytes_per_row']})*100<=total_log_size_in_bytes*{cfg['max_log_pct']}) THROW 51212,'log',1;
 BEGIN TRAN;
 UPDATE t SET ver=s.version_id,active=IIF(s.seq IS NULL,0,1),{assign} FROM {T}contracts t JOIN #s s ON t.seq=s.dirty;
 INSERT {T}contracts SELECT s.dirty,s.version_id,IIF(s.seq IS NULL,0,1),{cols} FROM #s s WHERE NOT EXISTS(SELECT 1 FROM {T}contracts t WHERE t.seq=s.dirty);
 INSERT {T}cuts SELECT MAX(version_id),@n,SYSUTCDATETIME() FROM #s;
 COMMIT;
END;
DROP TABLE #s;"""

def status(c):
    log(progress=position(c),version=version(c),batches=scalar(c,f"SELECT COUNT(*) FROM {T}batch"),
        metrics=list(c.execute(f"SELECT MIN(mem),MAX(logpct),SUM(ms),MIN(requested),MAX(requested) FROM {T}batch").fetchone()),
        log_mb=scalar(c,"SELECT total_log_size_in_bytes/1048576 FROM sys.dm_db_log_space_usage"))

def run():
    import pyodbc
    deadline=args.deadline if args.mode=="supervisor" else time.monotonic()+cfg["retry_seconds"]
    attempts=0
    while True:
        try:
            with closing(connect()) as c:
                lock(c)
                guard(c)
                validate(c)
                pos=position(c)
                log(resume=pos)
                while pos<N:
                    execsql(c,f"EXEC {P} ?",pos)
                    prev,pos=pos,position(c)
                    check(pos>prev,"no progress")
                    if args.mode=="worker" and pos==cfg["fault_at"]:
                        os._exit(73)
                for _ in range(5):
                    if not delta(c):break
                else:raise RuntimeError("unstable source")
                status(c)
                return
        except pyodbc.Error as err:
            codes=set(map(int,re.findall(r"\((\d+)\)",str(err))))&TRANSIENT
            if not codes and str(err.args[0])[:2]!="08" and err.args[0] not in ("HYT00","HYT01"):raise
            attempts+=1
            if time.monotonic()>=deadline or (1205 in codes and attempts>cfg["deadlock_attempts"]):raise
            log(retry=attempts,codes=sorted(codes))
            pause(min(cfg["backoff_max"],2**min(attempts,8)),deadline)

def verify(c):
    check(position(c)==N and version(c)==cfg["expected_version"],"incomplete")
    end=0
    size=e
    for lo,hi,req,nxt,reason in c.execute(f"SELECT lo,hi,requested,nxt,reason FROM {T}batch ORDER BY hi"):
        check(lo==end+1 and req==size and 0<hi-end<=size and nxt in levels,"range")
        if reason:check(nxt==levels[max(0,levels.index(size)-1)],"pressure")
        end,size=hi,nxt
    check(scalar(c,f"EXEC ('SELECT COUNT_BIG(*) FROM dbo.{cfg['changes']} WHERE version_id>{version(c)}') AT [{L}]")==0,"pending")
    check([x[0] for x in cfg["expected"]]==list(views),"manifest")
    for name,n,digest in cfg["expected"]:
        h=hashlib.sha256()
        count=0
        last=("",0)
        for row in c.execute(f"SELECT * FROM {T}{name} ORDER BY f01,occ"):
            key=row[0],row[-1]
            check(key>last,"duplicate")
            last=key
            count+=1
            h.update(('|'.join('~' if x is None else str(int(x)) if isinstance(x,bool) else str(x) for x in row[:-1])+chr(10)).encode('ascii'))
        log(view=name,rows=count,sha256=h.hexdigest())
        check((count,h.hexdigest())==(n,digest),"divergence "+name)
    log(verified=True)

def pause(delay,deadline):
    check(time.monotonic()+delay<deadline,"recovery deadline")
    time.sleep(delay)
    check(time.monotonic()<deadline,"recovery deadline")

def monitor(drill=False):
    # A sessão guardiã impede dois monitores do mesmo perfil.
    with closing(connect()) as observer:
        check(scalar(observer,"SET NOCOUNT ON; DECLARE @r int; EXEC @r=sys.sp_getapplock @Resource=?,@LockMode='Exclusive',@LockOwner='Session',@LockTimeout=0; SELECT @r",T+"monitor")>=0,"monitor busy")
        deadline=time.monotonic()+cfg["retry_seconds"]
        cmd=[sys.executable,"-I","-B",str(Path(__file__).resolve()),"supervisor","--deadline",str(deadline)]
        if args.config:cmd.extend(["--config",args.config])
        log(monitor=os.getpid(),retry_seconds=cfg["retry_seconds"])
        previous=None
        for generation in range(cfg["restart_limit"]+1):
            check(time.monotonic()<deadline,"restart expired")
            child=subprocess.Popen(cmd)
            log(supervisor=child.pid,generation=generation)
            try:
                if drill and generation==0:
                    while position(observer)<N//2:
                        check(child.poll() is None and time.monotonic()<deadline,"drill stalled")
                        time.sleep(.25)
                    check(scalar(observer,f"SELECT TOP 1 pid FROM {T}batch ORDER BY hi DESC")==child.pid,"wrong process")
                    child.kill()
                rc=child.wait()
            finally:
                if child.poll() is None:
                    child.terminate()
                    child.wait()
            if rc==0:
                check(position(observer)==N,"incomplete supervisor")
                if drill:
                    check(previous is not None and scalar(observer,f"SELECT pid FROM {T}batch WHERE lo=?",previous+1)==child.pid,"replacement missing")
                    log(successor=child.pid,first=previous+1)
                return
            check(rc not in (78,2,130,3221225786) and generation<cfg["restart_limit"],"supervisor stopped "+str(rc))
            pause(cfg["restart_delay"],deadline)
            previous=position(observer)
            log(restarting=rc,checkpoint=previous)
            if drill:check(previous<N,"missed drill")

def main():
    import pyodbc
    mode=args.mode
    if mode=="supervisor":
        check(args.deadline is not None and 0<args.deadline-time.monotonic()<=cfg["retry_seconds"],"invalid deadline")
        return run()
    if mode=="run":return monitor()
    with closing(connect()) as c:
        lock(c)
        guard(c)
        if mode in ("install","regress"):install(c)
        validate(c)
        status(c)
        if mode=="verify":return verify(c)
        if mode in ("install","status"):return
        fresh=position(c)==0
        if mode=="regress" and fresh:
            install(c)
            try:execsql(c,f"EXEC {P} 0,1")
            except pyodbc.Error as err:
                if "(52707)" not in str(err):raise
            else:raise RuntimeError("missing fault")
            check(position(c)==0 and not scalar(c,f"SELECT COUNT(*) FROM {T}contracts") and scalar(c,f"SELECT COUNT(*) FROM {T}audit WHERE code=52707"),"rollback")
            log(rollback=True)
    if mode=="regress" and fresh:
        child=subprocess.run([sys.executable,"-I","-B",__file__,"worker"]+sys.argv[2:])
        check(child.returncode==73,"worker")
        with closing(connect()) as c:
            check(position(c)==cfg["fault_at"],"checkpoint")
            log(abrupt_exit=73,checkpoint=position(c))
    if mode=="worker":return run()
    monitor(fresh)
    if mode=="regress":
        def state():
            with closing(connect()) as c:
                return position(c),version(c),scalar(c,f"SELECT COUNT(*) FROM {T}batch"),scalar(c,f"SELECT COUNT(*) FROM {T}contracts")
        before=state()
        monitor()
        check(state()==before,"replay")
        log(replay=before,fresh=fresh)

if __name__=="__main__":
    try:main()
    except Exception:
        if args.mode!="supervisor":raise
        import traceback
        traceback.print_exc()
        sys.exit(78)
