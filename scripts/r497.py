"""Noteri DEV R4. Synthetic source, stable separate trial per batch size."""
import json, os, re, subprocess, sys, time
from contextlib import closing
from pathlib import Path
from time import perf_counter as clock

TOTAL,INTERRUPT=1000000,400000
SIZES=(5000,25000,1000,10000)
SAMPLE=.10
def require(ok,code):
    if not ok: raise RuntimeError(code)
def connect():
    require(os.getenv('COMPUTERNAME','').lower()=='noteri' and os.getenv('GITHUB_REPOSITORY')=='ericson-j-santos/noteri-runtime','host')
    import pyodbc
    pyodbc.pooling=False
    db=pyodbc.connect('DRIVER={ODBC Driver 18 for SQL Server};SERVER=lpc:.;DATABASE=SIIAC_Lab_Dest;Trusted_Connection=yes;Encrypt=yes;TrustServerCertificate=yes;APP=SIIAC_R497',autocommit=True,timeout=15)
    db.timeout=150
    return db
def emit(**kw): print('R497',json.dumps(kw),flush=True)
def proc(size):
    require(size in SIZES,'size')
    return 'dbo.SIIAC2_exec_carga_lote_R497_'+str(size)
def prefix(size): return 'dbo.R497_'+str(size)+'_'
def definition(size):
    src=Path(__file__).with_name('siiac97.sql').read_text(encoding='utf8')
    s=src.replace('dbo.SIIAC2_exec_carga_lote',proc(size)).replace('dbo.R397_',prefix(size))
    s=s.replace('@tamanho int=5000',f'@tamanho int={size}').replace('@total int=100000,',f'@total int={TOTAL},')
    s=s.replace('@lote NOT BETWEEN 1 AND 100000 OR @tamanho NOT BETWEEN 1 AND 10000 OR @total NOT BETWEEN 1 AND 100000',f'@lote NOT BETWEEN 1 AND {TOTAL//size} OR @tamanho<>{size} OR @total<>{TOTAL}')
    s=s.replace('1000*e.x i FROM','1000*e.x+10000*f.x i FROM').replace('CROSS JOIN d e)','CROSS JOIN d e CROSS JOIN (VALUES(0),(1),(2))f(x))')
    require('10000*f.x' in s and f'@total<>{TOTAL}' in s,'template')
    return s
def install(c,size):
    name=proc(size)
    t=prefix(size)
    sql=definition(size)
    if c.execute("SELECT OBJECT_ID(?)",name).fetchone()[0] is None:
        c.execute('SET XACT_ABORT ON; BEGIN TRAN')
        c.execute(f'CREATE TABLE {t}dados(contrato int NOT NULL,motivo int,tipo int,ano int,unidade int,detalhe int NULL)')
        c.execute(f'CREATE TABLE {t}marco(lote int PRIMARY KEY,tamanho int,total int,linhas int,pid int,instante datetime2)')
        c.execute(f'CREATE TABLE {t}auditoria(lote int,erro int,instante datetime2)')
        c.execute(sql)
        c.execute('COMMIT')
    require(c.execute('SELECT OBJECT_DEFINITION(OBJECT_ID(?))',name).fetchone()[0].replace(chr(13),'').strip()==sql.strip(),'definition')
def worker(size,mode):
    with closing(connect()) as db:
        for i in range(1,TOTAL//size+1):
            db.execute('EXEC '+proc(size)+' ?,?,?,?',i,size,TOTAL,int(mode=='interrupt' and i==INTERRUPT//size+1)).close()
def sample(c):
    return list(map(int,c.execute('SELECT physical_memory_in_use_kb*CAST(1024 AS bigint),used_log_space_in_bytes,(SELECT SUM(CAST(size AS bigint))*8192 FROM sys.database_files WHERE type=1) FROM sys.dm_os_process_memory CROSS JOIN sys.dm_db_log_space_usage').fetchone()))
def trial(c,size):
    install(c,size)
    t=prefix(size)
    fail=INTERRUPT//size+1
    def state():
        return tuple(c.execute(f'SELECT (SELECT COUNT(*) FROM {t}marco),(SELECT COUNT(*) FROM {t}dados)').fetchone())
    def marks():
        return [tuple(x) for x in c.execute(f'SELECT * FROM {t}marco ORDER BY lote')]
    old=c.execute('SELECT metrics FROM dbo.R497_results WHERE batch=?',size).fetchone()
    if old:
        require(state()==(TOTAL//size,TOTAL*2),'persisted_state')
        emit(reused=json.loads(old[0]))
        return
    require(state()==(0,0),'partial_prior_trial')
    samples=[sample(c)]
    def launch(mode):
        with subprocess.Popen([sys.executable,'-I','-B',__file__,mode,str(size)]) as child:
            try:
                while child.poll() is None:
                    if mode!='replay': samples.append(sample(c))
                    if mode=='interrupt' and c.execute(f'SELECT 1 FROM {t}marco WITH (READUNCOMMITTED) WHERE lote=? AND pid=?',fail,child.pid).fetchone():
                        child.kill()
                        require(child.wait(timeout=15)!=0,'kill')
                        break
                    require(clock()-start<1200,'timeout')
                    time.sleep(SAMPLE)
                else: require(child.returncode==0 and mode!='interrupt','worker')
            finally:
                if child.poll() is None: child.kill()
        return child.pid
    start=clock()
    first=launch('interrupt')
    require(state()==(fail-1,INTERRUPT*2),'rollback')
    c.execute(f'INSERT {t}auditoria VALUES (?,-97,SYSUTCDATETIME())',fail)
    midpoint=clock()
    second=launch('resume')
    elapsed=clock()-start
    samples.append(sample(c))
    peaks=list(map(max,zip(*samples)))
    result=dict(size=size,seconds=round(elapsed,4),resume=round(elapsed-midpoint+start,4),initial=samples[0],peak=peaks,final=samples[-1],samples=len(samples),pids=[first,second],sha=os.environ['GITHUB_SHA'])
    emit(measured=result)
    before=marks()
    require(state()==(TOTAL//size,2*TOTAL),'total')
    launch('replay')
    require(before==marks() and state()==(TOTAL//size,2*TOTAL),'replay')
    result['replay']=True
    c.execute('INSERT dbo.R497_results(batch,metrics) VALUES (?,?)',size,json.dumps(result))
def validate(c,size):
    t=prefix(size)
    r=json.loads(c.execute('SELECT metrics FROM dbo.R497_results WHERE batch=?',size).fetchone()[0])
    p,q=r['pids']
    require(p!=q and r['replay'] and r['size']==size,'pid')
    m=[tuple(x) for x in c.execute(f'SELECT lote,tamanho,total,linhas,pid FROM {t}marco ORDER BY lote')]
    require(m==[(i,size,TOTAL,size*2,p if i*size<=INTERRUPT else q) for i in range(1,TOTAL//size+1)],'markers')
    require([tuple(x) for x in c.execute(f'SELECT lote,erro FROM {t}auditoria')]==[(INTERRUPT//size+1,-97)],'audit')
    # Every in-range ID must occur, with all six columns and the exact frequency.
    # Stream each row without a large server-side sort or memory grant.
    c.timeout=420
    started=clock()
    freq=bytearray(TOTAL+1)
    rows=0
    cur=c.execute(f'SELECT contrato,motivo,tipo,ano,unidade,detalhe FROM {t}dados')
    while True:
        batch=cur.fetchmany(8192)
        if not batch: break
        for i,motivo,tipo,ano,unidade,detalhe in batch:
            if not (1<=i<=TOTAL and motivo==i%7 and tipo==1 and ano==2026 and unidade==i%11 and detalhe==(None if i%3==0 else 8)):
                raise RuntimeError('content')
            freq[i]+=1
        rows+=len(batch)
    cur.close()
    missing=sum(max(0,(1 if i%2 else 3)-freq[i]) for i in range(1,TOTAL+1))
    excess=rows-2*TOTAL+missing
    check=(TOTAL-freq.count(0)+1,rows,missing,excess)
    emit(seconds_read=round(clock()-started,4),size=size,counts=check)
    require(check==(TOTAL,TOTAL*2,0,0),'content')
    emit(validated=size,counts=check,pids=[p,q])
    return r
def rank(x):
    return (x['seconds'],x['peak'][1]-x['initial'][1],x['peak'][0]-x['initial'][0],x['size'])
def main(mode):
    if mode=='verify':
        with closing(connect()) as c:
            results=[validate(c,s) for s in SIZES]
            winner=min(results,key=rank)
            c.execute("IF NOT EXISTS(SELECT 1 FROM dbo.R497_choice WHERE trial=1) INSERT dbo.R497_choice VALUES(1,?,?)",winner['size'],os.environ['GITHUB_SHA'])
            require(c.execute('SELECT batch FROM dbo.R497_choice WHERE trial=1').fetchone()[0]==winner['size'],'choice')
            emit(winner=winner['size'],sha=os.environ['GITHUB_SHA'])
    elif mode=='benchmark':
        with closing(connect()) as c:
            require(c.execute("SELECT MIN(available_bytes) FROM sys.database_files f CROSS APPLY sys.dm_os_volume_stats(DB_ID(),f.file_id)").fetchone()[0]>3*1024**3,'space')
            c.execute("IF OBJECT_ID('dbo.R497_results') IS NULL CREATE TABLE dbo.R497_results(batch int PRIMARY KEY,metrics varchar(2000))")
            c.execute("IF OBJECT_ID('dbo.R497_choice') IS NULL CREATE TABLE dbo.R497_choice(trial int PRIMARY KEY,batch int,sha varchar(40))")
            for size in SIZES: trial(c,size)
    else: worker(int(sys.argv[2]),mode)
if __name__=='__main__':
    try: main(sys.argv[1])
    except Exception as e:
        emit(error=type(e).__name__,state=str(e.args[0])[:5] if e.args else "",reason=str(e) if isinstance(e,RuntimeError) else '',codes=re.findall(r'\(([0-9]+)\)',str(e))[:5],line=sys.exc_info()[2].tb_next.tb_lineno if sys.exc_info()[2].tb_next else 0)
        sys.exit(1)
