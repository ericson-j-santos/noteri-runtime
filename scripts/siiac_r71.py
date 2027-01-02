"""SIIAC R7.1 - laboratory only."""
import sys, os, json, ctypes, importlib.util
from contextlib import closing
from pathlib import Path
# 01 Parameters
HOST="noteri"
TAG="R7197"
TASK="SIIAC-R7197"
# 02 Processing
def inspect():
    import pyodbc
    with closing(pyodbc.connect("DRIVER={ODBC Driver 18 for SQL Server};SERVER=lpc:.;DATABASE=SIIAC_Lab_Dest;Trusted_Connection=yes;Encrypt=yes;TrustServerCertificate=yes",timeout=10)) as db:
        data=list(db.execute("SELECT COUNT(*),MAX(hi),OBJECT_ID('dbo.R7197_batch'),(SELECT COUNT(*) FROM sys.servers WHERE name='R52_954' AND provider_string LIKE '%Encrypt=Strict;ServerCertificate=%') FROM dbo.R7097_batch").fetchone())
    print(json.dumps(dict(admin=bool(ctypes.windll.shell32.IsUserAnAdmin()),system=os.environ.get('USERNAME','').lower().endswith('$'),com=bool(importlib.util.find_spec('win32com')),sql=data)))

def capacity():
    import pyodbc, subprocess
    with closing(pyodbc.connect("DRIVER={ODBC Driver 18 for SQL Server};SERVER=lpc:.;DATABASE=SIIAC_Lab_Dest;Trusted_Connection=yes;Encrypt=yes;TrustServerCertificate=yes",timeout=10)) as db:
        x=list(db.execute("SELECT IS_SRVROLEMEMBER('sysadmin'),CONVERT(int,SERVERPROPERTY('EngineEdition')),(SELECT COUNT(*) FROM msdb.dbo.sysjobs WHERE name='SIIAC-R7197')").fetchone())
        y=[list(z) for z in db.execute("SELECT LEFT(servicename,17),startup_type_desc,status_desc FROM sys.dm_server_services")]
    def query(*args):
        return subprocess.run(args,capture_output=True).stdout.lower()
    print(json.dumps(dict(sql=x,services=y,shutdown=b'seshutdownprivilege' in query('whoami','/priv'),runner=b'actions.runner' in query('sc.exe','query','type=','service','state=','all','bufsize=','1000000'),task=TASK.lower().encode() in query('schtasks','/query','/fo','csv'),session=bool(os.getenv('SESSIONNAME')),interactive=bool(ctypes.windll.user32.GetShellWindow()))))
MINUTES=1

import time, subprocess, hashlib
from tempfile import TemporaryDirectory

def check(ok,label):
    if not ok:raise RuntimeError(label)

def runtime():
    # Read the R7 profile without modifying any existing configuration.
    with TemporaryDirectory() as td:
        p=Path(td)/"profile.json"
        p.write_text(json.dumps({"tag":TAG}))
        saved=sys.argv
        try:
            sys.argv=["siiac_r7.py","run","--config",str(p)]
            sys.path.insert(0,str(Path(__file__).resolve().parent))
            import siiac_r7 as r
        finally:
            sys.argv=saved
    check(r.T=="dbo."+TAG+"_" and r.N==1000000 and r.cfg["retry_seconds"]==2400,"scope")
    if hasattr(r,"remote_sql"):return r
    r.remote_sql=r.SQL
    r.SQL=r.SQL.replace("INSERT #r EXEC (@q) AT [R52_954];",f"INSERT #r SELECT seq,{r.F} FROM {r.T}snapshot WHERE seq BETWEEN @last+1 AND @hi;")
    check(r.SQL!=r.remote_sql,"source drift")
    r.modules[r.P]=r.SQL
    with closing(r.connect()) as c:
        actual=(r.scalar(c,"SELECT OBJECT_DEFINITION(OBJECT_ID(?))",r.P) or "").replace(chr(13),"").strip()
        if actual==r.SQL.replace("CREATE PROCEDURE","ALTER PROCEDURE",1).strip():
            r.modules[r.P]=actual
        elif actual!=r.SQL.strip():
            print("sql_match",actual==r.remote_sql.strip(),len(actual),len(r.SQL),next((i for i,(a,b) in enumerate(zip(actual,r.SQL)) if a!=b),-1),flush=True)
    return r

def evidence():
    r=runtime()
    with closing(r.connect()) as c:
        r.validate(c)
        print(json.dumps([list(x) for x in c.execute(f"SELECT TOP 12 * FROM {r.T}events ORDER BY id DESC")],default=str))
        r.status(c)

def sql_step(r):
    t=r.T
    return f"""SET NOCOUNT ON; SET XACT_ABORT ON;
IF DB_NAME()<>N'SIIAC_Lab_Dest' OR SERVERPROPERTY('MachineName')<>N'Noteri' THROW 52810,'scope',1;
DECLARE @rc int,@p int,@boot datetime2,@state varchar(20),@until datetime2;
EXEC @rc=sys.sp_getapplock @Resource='{t}writer',@LockMode='Exclusive',@LockOwner='Session',@LockTimeout=0;
IF @rc<0 RETURN;
SELECT @state=phase,@until=deadline FROM {t}control WHERE id=1;
IF @state NOT IN ('RUN','STOP_TEST','BOOT_TEST') OR @until<=SYSUTCDATETIME() RETURN;
IF NOT EXISTS(SELECT 1 FROM sys.servers WHERE name='R52_954' AND is_rpc_out_enabled=1 AND is_remote_proc_transaction_promotion_enabled=0 AND provider_string LIKE '%Encrypt=Strict;ServerCertificate=%') THROW 52811,'certificate',1;
SELECT @boot=DATEADD(second,-CONVERT(int,ms_ticks/1000),SYSUTCDATETIME()) FROM sys.dm_os_sys_info;
SELECT @p=ISNULL(MAX(hi),0) FROM {t}batch;
IF @state='BOOT_TEST' AND EXISTS(SELECT 1 FROM {t}control WHERE DATEDIFF(second,boot,@boot)<60) RETURN;
IF @state='BOOT_TEST' UPDATE {t}control SET phase='RUN' WHERE id=1;
INSERT {t}events VALUES('start',@p,@@SPID,@boot,SYSUTCDATETIME());
WHILE @p<{r.N}
BEGIN
 IF SYSUTCDATETIME()>=@until THROW 52812,'expired',1;
 EXEC {r.P} @p;
 IF @p>=(SELECT MAX(hi) FROM {t}batch) THROW 52813,'stalled',1;
 SELECT @p=MAX(hi) FROM {t}batch;
 IF @state='STOP_TEST' AND @p>=200000
 BEGIN
  UPDATE {t}control SET phase='RUN' WHERE id=1;
  INSERT {t}events VALUES('stop_ready',@p,@@SPID,@boot,SYSUTCDATETIME());
  WAITFOR DELAY '00:02:00';
  UPDATE {t}control SET phase='BLOCKED' WHERE id=1;
  THROW 52814,'missed stop',1;
 END;
 IF @p>=600000 AND EXISTS(SELECT 1 FROM {t}control WHERE reboot=1 AND phase='RUN')
 BEGIN
  UPDATE {t}control SET phase='BOOT_TEST',boot=@boot,reboot=0 WHERE id=1;
  INSERT {t}events VALUES('boot_ready',@p,@@SPID,@boot,SYSUTCDATETIME());
  RETURN;
 END;
END;
DECLARE @cut bigint=ISNULL((SELECT MAX(id) FROM {t}cuts),0);
IF @cut=0
BEGIN
IF NOT EXISTS(SELECT 1 FROM {t}stage WHERE prior=0) THROW 52825,'missing delta',1;
SELECT * INTO #s FROM {t}stage WHERE prior=0;
{r.delta_sql(0).split("WHERE prior=0;")[-1]}
END;
IF ISNULL((SELECT MAX(id) FROM {t}cuts),0)<>4707 THROW 52815,'cut',1;
UPDATE {t}control SET phase='LOADED' WHERE id=1;
INSERT {t}events VALUES('loaded',@p,@@SPID,@boot,SYSUTCDATETIME());"""

def setup(reboot,transfer_fn=None):
    r=runtime()
    with closing(r.connect()) as c:
        r.lock(c)
        r.guard(c)
        r.modules[r.P]=r.remote_sql
        r.install(c)
        check(r.position(c)==0 and not r.scalar(c,"SELECT COUNT(*) FROM msdb.dbo.sysjobs WHERE name=?",TASK),"profile occupied")
        check(r.scalar(c,"SELECT COUNT(*) FROM sys.dm_server_services WHERE startup_type_desc='Automatic' AND status_desc='Running' AND servicename LIKE 'SQL Server Agent%'")==1,"agent")
        step=sql_step(r)
        t=r.T
        sql=f"""SET XACT_ABORT ON; SET NOCOUNT ON; BEGIN TRAN;
CREATE TABLE {t}control(id int PRIMARY KEY,phase varchar(20),boot datetime2,reboot bit,deadline datetime2);
CREATE TABLE {t}events(id int IDENTITY PRIMARY KEY,kind varchar(32),pos int,session_id int,boot datetime2,instant datetime2);
INSERT {t}control VALUES(1,'STOP_TEST',NULL,{int(reboot)},DATEADD(second,{r.cfg['retry_seconds']},SYSUTCDATETIME()));
DECLARE @job uniqueidentifier,@rc int,@cmd nvarchar(max)=?,@freq int={MINUTES};
EXEC @rc=msdb.dbo.sp_add_job @job_name=N'{TASK}',@enabled=0,@description=N'SIIAC R7.1 synthetic recovery #97',@job_id=@job OUTPUT;
IF @rc<>0 THROW 52821,'job',1;
EXEC @rc=msdb.dbo.sp_add_jobstep @job_id=@job,@step_name=N'R71',@subsystem=N'TSQL',@database_name=N'SIIAC_Lab_Dest',@command=@cmd;
IF @rc<>0 THROW 52822,'step',1;
EXEC @rc=msdb.dbo.sp_add_jobschedule @job_id=@job,@name=N'{TASK}-minute',@freq_type=4,@freq_interval=1,@freq_subday_type=4,@freq_subday_interval=@freq;
IF @rc<>0 THROW 52823,'schedule',1;
EXEC @rc=msdb.dbo.sp_add_jobserver @job_id=@job;
IF @rc<>0 THROW 52824,'server',1;
COMMIT;"""
        r.execsql(c,sql,step)
        check(r.scalar(c,"SELECT command FROM msdb.dbo.sysjobsteps s JOIN msdb.dbo.sysjobs j ON s.job_id=j.job_id WHERE j.name=?",TASK).replace("\r","")==step,"command")
    print("installed",flush=True)
    (transfer_fn or stage)()

def stop_test():
    r=runtime()
    t=r.T
    with closing(r.connect()) as c:
        for _ in range(210):
            row=c.execute(f"SELECT TOP 1 pos,session_id FROM {t}events WHERE kind='stop_ready' AND instant>DATEADD(second,-60,SYSUTCDATETIME()) AND id>(SELECT MAX(id) FROM {t}events WHERE kind='start') ORDER BY id DESC").fetchone()
            if row:break
            time.sleep(1)
        if not row:
            print(list(c.execute("SELECT TOP 1 h.run_status,h.sql_message_id,LEFT(h.message,350) FROM msdb.dbo.sysjobhistory h JOIN msdb.dbo.sysjobs j ON j.job_id=h.job_id WHERE j.name=? AND h.step_id=1 ORDER BY instance_id DESC",TASK)))
            raise RuntimeError("missing stop point")
        p,sid=map(int,row)
        check(0<p<r.N and r.position(c)==p and sid>0,"point")
        time.sleep(2)
        r.execsql(c,f"""IF NOT EXISTS(SELECT 1 FROM sys.dm_exec_sessions s JOIN sys.dm_exec_requests d ON s.session_id=d.session_id
JOIN msdb.dbo.sysjobs j ON CHARINDEX(CONVERT(varchar(32),CONVERT(binary(16),j.job_id),2),UPPER(s.program_name))>0
WHERE j.name=N'{TASK}' AND d.database_id=DB_ID() AND s.session_id={sid} AND d.wait_type='WAITFOR' AND d.open_transaction_count=0)
THROW 52830,'wrong session',1;
EXEC msdb.dbo.sp_stop_job @job_name=N'{TASK}';""")
        print("monitor_stopped",p,sid,flush=True)
        for _ in range(200):
            if r.position(c)>p:break
            time.sleep(1)
        check(r.scalar(c,f"SELECT COUNT(*) FROM {t}events WHERE kind='start' AND pos=?",p)==1 and r.scalar(c,f"SELECT COUNT(*) FROM {t}batch WHERE lo=?",p+1)==1,"no recovery")
        print("automatic",p+1,flush=True)
    evidence()

def audit():
    # Independently retrieve current state from the live linked server.
    import hashlib
    r=runtime()
    with closing(r.connect()) as db:
        r.guard(db)
        r.lock(db)
        r.validate(db)
        db.timeout=480
        # Read via the allowed changes view instead of direct log access.
        version="EXEC ('SELECT MAX(version_id) FROM dbo.R6297_Changes') AT [R52_954]"
        check(r.scalar(db,version)==4707,"cut")
        db.execute(f"CREATE TABLE #live(seq int PRIMARY KEY,{r.D})").close()
        # Rebuild the reference on the source using anti-join and union, independent of the local updates.
        source=f"SELECT b.seq,{','.join('b.'+k for k in r.FIELDS)} FROM dbo.R6297_Base b WHERE NOT EXISTS(SELECT 1 FROM dbo.R6297_Changes d WHERE d.dirty=b.seq) UNION ALL SELECT seq,{r.F} FROM dbo.R6297_Changes WHERE seq IS NOT NULL"
        db.execute(f"INSERT #live EXEC ('{source}') AT [R52_954]").close()
        check(r.scalar(db,"SELECT COUNT(*) FROM #live")==1000000,"source")
        check(r.scalar(db,f"SELECT COUNT(*) FROM {r.T}contracts WHERE active=1")==1000000,"active")
        for left,right in [("#live",r.T+"contracts WHERE active=1"),(r.T+"contracts WHERE active=1","#live")]:
            columns="seq,"+",".join("CONVERT(varbinary(512),"+k+")" for k in r.FIELDS)
            check(not r.scalar(db,f"SELECT COUNT_BIG(*) FROM (SELECT {columns} FROM {left} EXCEPT SELECT {columns} FROM {right}) q(seq,{r.F})"),"difference")
        check(r.scalar(db,version)==4707,"source drift")
        print("independent=1000000 delta=0")
        r.verify(db)

def stage():
    r=runtime()
    t=r.T
    with closing(r.connect()) as c:
        r.guard(c)
        c.timeout=480
        check(r.scalar(c,"SELECT description FROM msdb.dbo.sysjobs WHERE name=?",TASK)=="SIIAC R7.1 synthetic recovery #97","job")
        check(r.position(c)==0,"already started")
        r.execsql(c,"EXEC msdb.dbo.sp_update_job @job_name=?,@enabled=0",TASK)
        time.sleep(3)
        r.lock(c)
        actual=r.scalar(c,"SELECT OBJECT_DEFINITION(OBJECT_ID(?))",r.P).replace("\r","").strip()
        check(actual in (r.SQL.strip(),r.remote_sql.strip(),r.SQL.replace("CREATE PROCEDURE","ALTER PROCEDURE",1).strip()),"definition")
        if not r.scalar(c,"SELECT OBJECT_ID(?)",t+"snapshot"):
            r.execsql(c,f"CREATE TABLE {t}snapshot(seq int PRIMARY KEY,{r.D})")
        cut="EXEC ('SELECT MAX(version_id) FROM dbo.R6297_Changes') AT [R52_954]"
        check(r.scalar(c,cut)==4707,"source version")
        for lo in range(1,r.N+1,25000):
            hi=lo+24999
            if not r.scalar(c,f"SELECT COUNT(*) FROM {t}snapshot WHERE seq BETWEEN {lo} AND {hi}"):
                r.execsql(c,f"INSERT {t}snapshot EXEC ('SELECT seq,{r.F} FROM dbo.R6297_Base WHERE seq BETWEEN {lo} AND {hi}') AT [R52_954]")
        check(r.scalar(c,f"SELECT COUNT(*) FROM {t}snapshot WHERE seq BETWEEN 1 AND {r.N}")==r.N,"incomplete")
        r.execsql(c,r.delta_sql(0).split("SELECT * INTO #s")[0])
        check(r.scalar(c,f"SELECT COUNT(*) FROM {t}stage WHERE prior=0 AND version_id<=4707")==4552 and r.scalar(c,cut)==4707,"cut")
        r.execsql(c,r.SQL.replace("CREATE PROCEDURE","ALTER PROCEDURE",1))
        installed=r.scalar(c,"SELECT OBJECT_DEFINITION(OBJECT_ID(?))",r.P).replace(chr(13),"").strip()
        check(installed in (r.SQL.strip(),r.SQL.replace("CREATE PROCEDURE","ALTER PROCEDURE",1).strip()),"local procedure mismatch")
        r.modules[r.P]=installed
        r.validate(c)
        step=sql_step(r)
        check(" EXEC (" not in step,"remote in step")
        r.execsql(c,"EXEC msdb.dbo.sp_update_jobstep @job_name=?,@step_id=1,@command=?",TASK,step)
        check(r.scalar(c,"SELECT command FROM msdb.dbo.sysjobsteps s JOIN msdb.dbo.sysjobs j ON s.job_id=j.job_id WHERE j.name=?",TASK).replace("\r","")==step,"job drift")
        r.execsql(c,f"UPDATE {t}control SET phase='STOP_TEST',deadline=DATEADD(second,2400,SYSUTCDATETIME()) WHERE id=1")
    with closing(r.connect()) as c:
        r.execsql(c,"EXEC msdb.dbo.sp_update_job @job_name=?,@enabled=1",TASK)
    stop_test()

def diagnose():
    r=runtime()
    with closing(r.connect()) as c:
        r.validate(c)
        for row in c.execute("SELECT TOP 5 h.run_status,h.sql_message_id,LEFT(h.message,500) FROM msdb.dbo.sysjobhistory h JOIN msdb.dbo.sysjobs j ON j.job_id=h.job_id WHERE j.name=? AND h.step_id=1 ORDER BY instance_id DESC",TASK):
            print("history",row[0],row[1],row[2].split(". ",1)[-1][:350])
        print("phase",list(c.execute(f"SELECT phase,deadline FROM {r.T}control").fetchone()))
        print("boot",r.scalar(c,"SELECT DATEADD(second,-CONVERT(int,ms_ticks/1000),SYSUTCDATETIME()) FROM sys.dm_os_sys_info"))
    evidence()

def recover():
    r=runtime()
    with closing(r.connect()) as c:
        print("progress",r.position(c),r.scalar(c,f"SELECT phase FROM {r.T}control"),flush=True)
    diagnose()
    with closing(r.connect()) as c:
        r.lock(c)
        p=r.position(c)
        check(0<p<500000 and r.scalar(c,f"SELECT phase FROM {r.T}control")=="BLOCKED","not blocked")
        check(r.scalar(c,"SELECT command FROM msdb.dbo.sysjobsteps s JOIN msdb.dbo.sysjobs j ON s.job_id=j.job_id WHERE j.name=?",TASK).replace("\r","")==sql_step(r),"job drift")
        r.execsql(c,f"UPDATE {r.T}control SET phase='STOP_TEST' WHERE id=1 AND phase='BLOCKED'")
    stop_test()

def finish():
    r=runtime()
    diagnose()
    with closing(r.connect()) as c:
        if r.scalar(c,f"SELECT phase FROM {r.T}control")=="RUN":
            print("log",list(c.execute("SELECT used_log_space_in_percent,log_reuse_wait_desc,recovery_model_desc FROM sys.dm_db_log_space_usage CROSS JOIN sys.databases WHERE sys.databases.database_id=DB_ID()").fetchone()))
            time.sleep(65)
    with closing(r.connect()) as c:
        phase=r.scalar(c,f"SELECT phase FROM {r.T}control WHERE id=1")
        check(phase=="LOADED","pending "+phase)
        before=r.scalar(c,f"SELECT COUNT(*) FROM {r.T}batch")
    r.run()
    with closing(r.connect()) as c:
        check(before==r.scalar(c,f"SELECT COUNT(*) FROM {r.T}batch"),"replay")
        print("replay",before)
    evidence()
    audit()
    with closing(r.connect()) as c:
        check(r.scalar(c,"SELECT command FROM msdb.dbo.sysjobsteps s JOIN msdb.dbo.sysjobs j ON s.job_id=j.job_id WHERE j.name=?",TASK).replace("\r","")==sql_step(r),"drift")
        r.execsql(c,"EXEC msdb.dbo.sp_update_job @job_name=?,@enabled=0",TASK)
        check(r.scalar(c,"SELECT enabled FROM msdb.dbo.sysjobs WHERE name=?",TASK)==0,"disable")
        print("verified_idle")

if __name__=="__main__":
    check(os.environ.get("COMPUTERNAME","").lower()==HOST,"host")
    {"recover":recover,"stage":stage,"diagnose":diagnose,"capacity":capacity,"inspect":inspect,"setup":lambda:setup(False),"full":lambda:setup(True),"evidence":evidence,"finish":finish,"audit":audit}[sys.argv[1]]()
