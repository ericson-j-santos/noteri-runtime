import os, sys, subprocess, time, json, re
from pathlib import Path
from contextlib import closing
import pyodbc
pyodbc.pooling=False
TOTAL,SIZE,FAIL=100000,5000,9
N=(TOTAL+SIZE-1)//SIZE
PROC='dbo.SIIAC2_exec_carga_lote'
def connect():
    if os.getenv('COMPUTERNAME','').lower()!='noteri' or os.getenv('GITHUB_REPOSITORY')!='ericson-j-santos/noteri-runtime': raise RuntimeError('wrong_target')
    db=pyodbc.connect('DRIVER={ODBC Driver 18 for SQL Server};SERVER=lpc:.;DATABASE=SIIAC_Lab_Dest;Trusted_Connection=yes;Encrypt=yes;TrustServerCertificate=yes;APP=SIIAC_R397',autocommit=True,timeout=10)
    db.timeout=50
    return db
def report(**kw):
    print('BENCH97',json.dumps(kw),flush=True)
def worker(mode):
    with closing(connect()) as db:
        for i in range(1,N+1):
            db.execute('EXEC '+PROC+' ?,?,?,?',i,SIZE,TOTAL,int(mode=='interrupt' and i==FAIL)).close()
def run(db):
    sql=Path(__file__).with_name('siiac97.sql').read_text(encoding='utf8')
    old=db.execute('SELECT OBJECT_DEFINITION(OBJECT_ID(?))',PROC).fetchone()[0]
    if old is None:
        db.execute('BEGIN TRAN')
        db.execute('CREATE TABLE dbo.R397_dados(contrato int NOT NULL,motivo int,tipo int,ano int,unidade int,detalhe int NULL)')
        db.execute('CREATE TABLE dbo.R397_marco(lote int PRIMARY KEY,tamanho int,total int,linhas int,pid int,instante datetime2)')
        db.execute('CREATE TABLE dbo.R397_auditoria(lote int,erro int,instante datetime2)')
        db.execute(sql)
        db.execute('COMMIT')
    def norm(s): return s.replace(chr(13),'').strip()
    if norm(db.execute('SELECT OBJECT_DEFINITION(OBJECT_ID(?))',PROC).fetchone()[0])!=norm(sql): raise RuntimeError('definition_conflict')
    def count():
        return tuple(db.execute('SELECT (SELECT COUNT(*) FROM dbo.R397_marco),(SELECT COUNT(*) FROM dbo.R397_dados)').fetchone())
    def sample():
        return [int(x) for x in db.execute('SELECT physical_memory_in_use_kb*CAST(1024 AS bigint),used_log_space_in_bytes,(SELECT SUM(CAST(size AS bigint))*8192 FROM sys.database_files WHERE type=1) FROM sys.dm_os_process_memory CROSS JOIN sys.dm_db_log_space_usage').fetchone()]
    # Preserve the exact failed pilot once. No automatic resets on later runs.
    if count()==(8,80000) and db.execute("SELECT COUNT(*) FROM dbo.R397_auditoria WHERE lote=9 AND erro=51008").fetchone()[0]==1 and not db.execute("SELECT OBJECT_ID('dbo.R397_pilot_dados')").fetchone()[0]:
        db.execute("SET XACT_ABORT ON; BEGIN TRAN")
        for suffix in ('dados','marco','auditoria'):
            db.execute("EXEC sys.sp_rename 'dbo.R397_"+suffix+"','R397_pilot_"+suffix+"'").close()
            db.execute("SELECT TOP(0) * INTO dbo.R397_"+suffix+" FROM dbo.R397_pilot_"+suffix)
        db.execute("ALTER TABLE dbo.R397_marco ADD PRIMARY KEY(lote)")
        db.execute("EXEC sys.sp_recompile 'dbo.SIIAC2_exec_carga_lote'").close()
        db.execute('COMMIT')
        report(pilot_preserved=True)
    before=count()
    report(installed=True,existing=before)
    if before[0] not in (0,FAIL-1,N) or before[1]!=before[0]*SIZE*2: raise RuntimeError('state_conflict')
    samples=[sample()]
    def launch(mode):
        t=time.perf_counter()
        with subprocess.Popen([sys.executable,'-I','-B',__file__,mode]) as child:
            try:
                while child.poll() is None:
                    samples.append(sample())
                    if mode=='interrupt' and db.execute("SELECT 1 FROM dbo.R397_marco WITH (READUNCOMMITTED) WHERE lote=? AND pid=?",FAIL,child.pid).fetchone():
                        # Only observe the uncommitted marker as a fault trigger. Acceptance uses committed reads.
                        time.sleep(.2)
                        child.kill()
                        child.wait(timeout=10)
                        if child.returncode==0: raise RuntimeError('unexpected_exit')
                        break
                    if time.perf_counter()-t>180: raise RuntimeError('execution_timeout')
                    time.sleep(.05)
                else:
                    if child.returncode or mode=='interrupt': raise RuntimeError('worker_failed')
            finally:
                if child.poll() is None: child.kill()
        report(mode=mode,pid=child.pid,seconds=round(time.perf_counter()-t,4),state=count())
    start=time.perf_counter()
    if before[0]==0:
        launch('interrupt')
        if count()!=(8,80000): raise RuntimeError('rollback_failed')
        db.execute('INSERT dbo.R397_auditoria VALUES (?, -97, SYSUTCDATETIME())',FAIL)
    if before[0]<N: launch('resume')
    elapsed=time.perf_counter()-start
    samples.append(sample())
    report(seconds=round(elapsed,4),samples=len(samples),initial=samples[0],peaks=list(map(max,zip(*samples))),final=samples[-1],complete_trial=before[0]==0)
    previous=list(map(tuple,db.execute('SELECT * FROM dbo.R397_marco ORDER BY lote')))
    launch('replay')
    if previous!=list(map(tuple,db.execute('SELECT * FROM dbo.R397_marco ORDER BY lote'))) or count()!=(N,TOTAL*2): raise RuntimeError('replay_failed')
    report(replay='unchanged')
try:
    if len(sys.argv)>1: worker(sys.argv[1])
    else:
        with closing(connect()) as conn: run(conn)
except Exception as e:
    report(error=type(e).__name__,reason=str(e) if isinstance(e,RuntimeError) else '',codes=re.findall(r'\(([0-9]+)\)',str(e))[:6],line=sys.exc_info()[2].tb_next.tb_lineno if sys.exc_info()[2].tb_next else 0)
    sys.exit(1)
