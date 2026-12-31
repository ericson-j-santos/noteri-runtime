"""PC24x7 Noteri DEV. Reuse the R4 local connection and telemetry."""
import sys,subprocess,os,time,re,json
from contextlib import closing
from pathlib import Path
from collections import Counter
from time import perf_counter as now
sys.path.insert(0,str(Path(__file__).resolve().parent))
from r497 import connect,require,emit,sample,TOTAL,INTERRUPT
SQL=Path(__file__).with_suffix('.sql').read_text(encoding='utf8')
PROC='dbo.SIIAC2_exec_carga_lote_R597'
LEVELS=[1000,5000,10000,25000]
LIMITS=(1024,85,500,3)
def install(db):
    if db.execute('SELECT OBJECT_ID(?)',PROC).fetchone()[0] is None:
        db.execute('SET XACT_ABORT ON; BEGIN TRAN')
        db.execute('CREATE TABLE dbo.R597_dados(contrato int NOT NULL,motivo int,tipo int,ano int,unidade int,detalhe int NULL)')
        db.execute('CREATE TABLE dbo.R597_marco(ini int UNIQUE,fim int PRIMARY KEY,tamanho int,proximo int,estavel int,linhas int,mem bigint,pressao int,logpct decimal(7,3),ms int,motivo int,pid int,instante datetime2)')
        db.execute('CREATE TABLE dbo.R597_auditoria(ultimo int,erro int,instante datetime2)')
        db.execute('CREATE TABLE dbo.R597_resultado(id int PRIMARY KEY,resultado varchar(2000))')
        db.execute(SQL)
        db.execute('COMMIT')
    require(db.execute('SELECT OBJECT_DEFINITION(OBJECT_ID(?))',PROC).fetchone()[0].replace(chr(13),'').strip()==SQL.strip(),'definition')
def last(c):return c.execute('SELECT ISNULL(MAX(fim),0) FROM dbo.R597_marco').fetchone()[0]
def marks(c):return [tuple(x) for x in c.execute('SELECT * FROM dbo.R597_marco ORDER BY fim')]
def execute(c,pos,pause):
    c.execute('EXEC '+PROC+' ?,?,?,?,?,?',pos,int(pause),*LIMITS).close()
def worker(c,mode):
    pos=last(c)
    while pos<TOTAL:
        execute(c,pos,mode=='interrupt' and pos==INTERRUPT)
        newer=last(c)
        require(newer>pos,'stalled')
        pos=newer
def bench(c):
    require(c.execute('SELECT batch FROM dbo.R497_choice WHERE trial=1').fetchone()[0]==25000,'R4')
    install(c)
    prev=c.execute('SELECT resultado FROM dbo.R597_resultado WHERE id=1').fetchone()
    if prev:
        emit(reused=json.loads(prev[0]))
        return
    require(last(c) in (0,INTERRUPT),'incomplete')
    samples=[sample(c)]
    def launch(mode):
        with subprocess.Popen([sys.executable,'-I','-B',__file__,mode]) as child:
            try:
                while child.poll() is None:
                    samples.append(sample(c))
                    if mode=='interrupt' and c.execute('SELECT 1 FROM dbo.R597_marco WITH (READUNCOMMITTED) WHERE ini=? AND pid=?',INTERRUPT+1,child.pid).fetchone():
                        child.kill()
                        require(child.wait(timeout=15)!=0,'kill')
                        break
                    require(now()-start<1800,'timeout')
                    time.sleep(.1)
                else: require(mode=='resume' and child.returncode==0,'worker')
            finally:
                if child.poll() is None: child.kill()
        return child.pid
    start=now()
    fresh=last(c)==0
    first=launch('interrupt') if fresh else marks(c)[0][11]
    require(last(c)==INTERRUPT and c.execute('SELECT COUNT(*) FROM dbo.R597_dados').fetchone()[0]==2*INTERRUPT,'rollback')
    c.execute('IF NOT EXISTS(SELECT 1 FROM dbo.R597_auditoria WHERE erro=-97) INSERT dbo.R597_auditoria VALUES(?,-97,SYSUTCDATETIME())',INTERRUPT)
    split=now()
    second=launch('resume')
    end=now()
    samples.append(sample(c))
    result=dict(seconds=round(end-start,4),resume=round(end-split,4),initial=samples[0],peak=list(map(max,zip(*samples))),final=samples[-1],samples=len(samples),pids=[first,second],fresh=fresh,limits=LIMITS,sha=os.environ['GITHUB_SHA'])
    emit(measured=result)
    before=marks(c)
    require(last(c)==TOTAL,'incomplete')
    for row in before: execute(c,row[0]-1,False)
    require(before==marks(c),'replay')
    result['replay']=True
    c.execute('INSERT dbo.R597_resultado VALUES(1,?)',json.dumps(result))
def decide(size,stable,mem,pressure,log,ms):
    low,high,slow,k=LIMITS
    reason=int(mem<low or pressure==1)+2*int(log>=high)+4*int(ms>=slow)
    stable=stable+1 if not reason and ms*5<=slow*4 and log<=high-5 and mem*10>=low*11 else 0
    step=-1 if reason else int(stable>=k)
    return LEVELS[max(0,min(3,LEVELS.index(size)+step))],stable%k,reason
def verify(c):
    result=json.loads(c.execute('SELECT resultado FROM dbo.R597_resultado WHERE id=1').fetchone()[0])
    emit(result=result)
    a,b=result['pids']
    require(a!=b and result['replay'] and list(LIMITS)==result['limits'],'trial')
    require([tuple(x) for x in c.execute('SELECT ultimo,erro FROM dbo.R597_auditoria')]==[(INTERRUPT,-97)],'audit')
    end,expected,ok=0,25000,0
    counts,reasons=Counter(),Counter()
    up=down=0
    data=marks(c)
    for start,stop,size,nxt,stable,rows,mem,pressure,log,ms,reason,pid,ts in data:
        limit=INTERRUPT if end<INTERRUPT else TOTAL
        require(start==end+1 and stop==min(limit,end+size) and size==expected and rows==2*(stop-end) and pid==(a if end<INTERRUPT else b),'range')
        expected,ok,mask=decide(size,ok,mem,pressure,log,ms)
        require((nxt,stable,reason)==(expected,ok,mask),'decision')
        counts[size]+=1
        reasons[reason]+=1
        up+=int(nxt>size and stop<TOTAL)
        down+=int(nxt<size and stop<TOTAL)
        if start==INTERRUPT+1: emit(resumed_at=start,size=size)
        end=stop
    require(end==TOTAL,'end')
    emit(batches=counts,signals=reasons,up=up,down=down,min_free_mb=min(x[6] for x in data),max_log_pct=float(max(x[8] for x in data)),max_ms=max(x[9] for x in data))
    # Boundary tests of the exact SQL decision expression without touching persistent data.
    body=SQL[SQL.index(' SET @reason='):SQL.index(' INSERT dbo.R597_marco')]
    for mem,pressure,log,ms,stable in [(500,0,30,20,0),(4096,1,30,20,0),(4096,0,85,20,0),(4096,0,30,500,0),(4096,0,30,20,2),(4096,0,82,20,2),(500,1,94,700,0)]:
        v=tuple(c.execute('DECLARE @mem int=?,@pressure int=?,@log int=?,@ms int=?,@ok int=?,@size int=10000,@next int,@reason int,@memMinMB int=?,@logMaxPct int=?,@leituraMaxMs int=?,@estaveis int=?; '+body+' SELECT @next,@ok,@reason',mem,pressure,log,ms,stable,*LIMITS).fetchone())
        require(v==decide(10000,stable,mem,pressure,log,ms),'boundary')
    freq=bytearray(TOTAL+1)
    c.timeout=420
    cur=c.execute('SELECT contrato,motivo,tipo,ano,unidade,detalhe FROM dbo.R597_dados')
    while True:
        batch=cur.fetchmany(8192)
        if not batch:break
        for i,m,t,y,u,d in batch:
            require(1<=i<=TOTAL and (m,t,y,u,d)==(i%7,1,2026,i%11,None if i%3==0 else 8),'content')
            freq[i]+=1
    missing=sum(max(0,(1 if i%2 else 3)-freq[i]) for i in range(1,TOTAL+1))
    excess=sum(freq)-TOTAL*2+missing
    emit(contracts=TOTAL+1-freq.count(0),rows=sum(freq),missing=missing,excess=excess,sql_tests=7,replay=True)
    require(missing==excess==0 and len(counts)>1,'acceptance')
if __name__=='__main__':
    try:
        mode=sys.argv[1]
        with closing(connect()) as db:
            if mode=='benchmark':bench(db)
            elif mode=='verify':verify(db)
            else:worker(db,mode)
    except Exception as e:
        emit(error=type(e).__name__,reason=str(e) if isinstance(e,RuntimeError) else '',codes=re.findall(r'\(([0-9]+)\)',str(e))[:6],line=sys.exc_info()[2].tb_next.tb_lineno if sys.exc_info()[2].tb_next else 0)
        sys.exit(1)
