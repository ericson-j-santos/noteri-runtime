"""PC24x7 Noteri DEV. Reuse the R4 local connection and telemetry."""
import sys,subprocess,os,time,re,json
from contextlib import closing
from pathlib import Path
from collections import Counter
from time import perf_counter as now
sys.path.insert(0,str(Path(__file__).resolve().parent))
from r497 import connect,require,emit,sample,TOTAL,INTERRUPT
import zlib,base64,hashlib
TRIAL=1
TAG='RL97'
PROOFS=[["p1",1010000,"179caf3800ad0f631f63d6cc9c04dd539e2e18f44061efa8c3a927b1406f5507"],["p2",1000000,"267ab05bae9ced241d1643bd86161c5f21112c02c7e9da322cd42f2fe24d21db"],["c",656250,"a04d7507c590dc329a82a2de8ee51d38bb6be7463116d660581e2c98ca148155"],["m",1500000,"41bb7c1ce929cc3b45c1529fa28c74a81662830121972b9ae7901f56f0c7182e"],["a",200000,"2547bafbb0354c5a8fc2529365393722b1cb6a4f8947ab865122cd6b19d7e4e6"]]
def emit(**kw):print('HOM97',json.dumps(kw),flush=True)
SQL=Path(__file__).with_suffix('.sql').read_text(encoding='utf8')
PROC='dbo.SIIAC2_exec_carga_lote_'+TAG
LEVELS=[1000,5000,10000,25000]
LIMITS=(1024,85,500,3)
def install(db):
    if db.execute('SELECT OBJECT_ID(?)',PROC).fetchone()[0] is None:
        db.execute('SET XACT_ABORT ON; BEGIN TRAN')
        packet=json.loads(zlib.decompress(base64.b64decode(os.environ['FIXTURE'],validate=True)))
        require(packet['n']==TOTAL and packet['proof']==PROOFS and len(packet['profiles'])==64,'packet')
        db.execute('CREATE TABLE dbo.RL97_profiles(k int PRIMARY KEY,f02 date,f03 nvarchar(256),f04 nvarchar(256),f05 nvarchar(256),f06 nvarchar(256),f07 nvarchar(256),f08 nvarchar(256),f09 nvarchar(256),f10 bit,f11 bit,f12 nvarchar(256),f13 nvarchar(256),f14 nvarchar(256),f15 nvarchar(256),f16 nvarchar(256),f17 nvarchar(256),f18 nvarchar(256))')
        for k,profile in enumerate(packet['profiles']):
            require(len(profile)==17 and all(v is None or re.fullmatch('[A-Z0-9-]{1,16}',v) for v in profile),'fixture')
            db.execute('INSERT dbo.RL97_profiles VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)',k,*profile)
        db.execute('CREATE TABLE dbo.RL97_p1(f01 nvarchar(256) NOT NULL,f02 date,f03 nvarchar(256),f04 nvarchar(256),f05 nvarchar(256),f07 nvarchar(256),f08 nvarchar(256),f14 nvarchar(256),f10 bit,f11 bit,occ int NOT NULL,PRIMARY KEY(f01,occ))')
        db.execute('CREATE TABLE dbo.RL97_p2(f01 nvarchar(256) NOT NULL,f17 nvarchar(256),f18 nvarchar(256),occ int NOT NULL,PRIMARY KEY(f01,occ))')
        db.execute('CREATE TABLE dbo.RL97_c(f01 nvarchar(256) NOT NULL,f16 nvarchar(256),occ int NOT NULL,PRIMARY KEY(f01,occ))')
        db.execute('CREATE TABLE dbo.RL97_m(f01 nvarchar(256) NOT NULL,f03 nvarchar(256),f04 nvarchar(256),f05 nvarchar(256),f10 bit,f11 bit,occ int NOT NULL,PRIMARY KEY(f01,occ))')
        db.execute('CREATE TABLE dbo.RL97_a(f01 nvarchar(256) NOT NULL,occ int NOT NULL,PRIMARY KEY(f01,occ))')
        db.execute('CREATE TABLE dbo.'+TAG+'_marco(ini int UNIQUE,fim int PRIMARY KEY,tamanho int,proximo int,estavel int,linhas int,mem bigint,pressao int,logpct decimal(7,3),ms int,motivo int,pid int,instante datetime2)')
        db.execute('CREATE TABLE dbo.'+TAG+'_auditoria(ultimo int,erro int,instante datetime2)')
        db.execute('CREATE TABLE dbo.'+TAG+'_resultado(id int PRIMARY KEY,resultado varchar(2000))')
        db.execute(SQL)
        db.execute('COMMIT')
    require(db.execute('SELECT OBJECT_DEFINITION(OBJECT_ID(?))',PROC).fetchone()[0].replace(chr(13),'').strip()==SQL.strip(),'definition')
def last(c):return c.execute('SELECT ISNULL(MAX(fim),0) FROM dbo.'+TAG+'_marco').fetchone()[0]
def marks(c):return [tuple(x) for x in c.execute('SELECT * FROM dbo.'+TAG+'_marco ORDER BY fim')]
def execute(c,pos,pause):
    c.execute('EXEC '+PROC+' ?,?,?,?,?,?',pos,int(pause),*LIMITS).close()
def worker(c,mode):
    paused=-1
    for attempt in range(5):
        try:
            return cycle(c,mode)
        except Exception as exc:
            if '51212' not in str(exc) or c.execute('SELECT @@TRANCOUNT').fetchone()[0]:raise
            pos=last(c)
            wait=c.execute("SELECT log_reuse_wait_desc FROM sys.databases WHERE database_id=DB_ID()").fetchone()[0]
            emit(log_hold=pos,wait=wait,usage=sample(c))
            if pos==paused or wait not in ('NOTHING','CHECKPOINT','OLDEST_PAGE'): raise
            paused=pos
            c.execute('CHECKPOINT').close()
            c.execute('DROP TABLE #fonte')
            emit(after_checkpoint=sample(c))
    raise RuntimeError('hold_limit')
def cycle(c,mode):
    c.execute('CREATE TABLE #fonte(seq int PRIMARY KEY,f01 nvarchar(256),f02 date,f03 nvarchar(256),f04 nvarchar(256),f05 nvarchar(256),f06 nvarchar(256),f07 nvarchar(256),f08 nvarchar(256),f09 nvarchar(256),f10 bit,f11 bit,f12 nvarchar(256),f13 nvarchar(256),f14 nvarchar(256),f15 nvarchar(256),f16 nvarchar(256),f17 nvarchar(256),f18 nvarchar(256))')
    pos=last(c)
    # Keep the control loop local to SQL Server; every procedure call commits independently.
    c.timeout=1200
    c.execute("SET NOCOUNT ON; DECLARE @p int=?,@q int,@pause bit,@m int=?,@l int=?,@r int=?,@k int=?,@cut int=?; WHILE @p<1000000 BEGIN SET @pause=IIF(@p=@cut,1,0); EXEC "+PROC+" @p,@pause,@m,@l,@r,@k; SELECT @q=MAX(fim) FROM dbo."+TAG+"_marco; IF @q IS NULL OR @q<=@p THROW 51200,'No progress',1; SET @p=@q; END;",pos,*LIMITS,INTERRUPT if mode=='interrupt' else -1).close()
def bench(c):
    require(c.execute('SELECT batch FROM dbo.R497_choice WHERE trial=1').fetchone()[0]==25000,'R4')
    install(c)
    prev=c.execute('SELECT resultado FROM dbo.'+TAG+'_resultado WHERE id=1').fetchone()
    if prev:
        emit(reused=json.loads(prev[0]))
        return
    origin=last(c)
    prior=marks(c)
    emit(resuming=origin,previous=len(prior),log_wait=c.execute('SELECT log_reuse_wait_desc FROM sys.databases WHERE database_id=DB_ID()').fetchone()[0])
    require(origin<TOTAL,'incomplete')
    emit(recovery=c.execute("SELECT recovery_model_desc FROM sys.databases WHERE database_id=DB_ID()").fetchone()[0],baseline=sample(c))
    test=marks(c)
    c.execute("CREATE TABLE #fonte(seq int PRIMARY KEY,f01 nvarchar(256),f02 date,f03 nvarchar(256),f04 nvarchar(256),f05 nvarchar(256),f06 nvarchar(256),f07 nvarchar(256),f08 nvarchar(256),f09 nvarchar(256),f10 bit,f11 bit,f12 nvarchar(256),f13 nvarchar(256),f14 nvarchar(256),f15 nvarchar(256),f16 nvarchar(256),f17 nvarchar(256),f18 nvarchar(256))")
    try:
        c.execute('EXEC '+PROC+' @ultimo=?,@logMaxPct=1,@reserveMB=4096,@retries=0',origin).close()
        raise RuntimeError('guard_missing')
    except Exception as err:
        require('51212' in str(err),'guard_error')
    require(test==marks(c) and c.execute('SELECT @@TRANCOUNT').fetchone()[0]==0,'guard_advanced')
    c.execute('DROP TABLE #fonte')
    emit(guard_blocked=True,unchanged=True)
    samples=[sample(c)]
    def launch(mode):
        with subprocess.Popen([sys.executable,'-I','-B',__file__,mode,str(TRIAL)]) as child:
            try:
                while child.poll() is None:
                    samples.append(sample(c))
                    if mode=='interrupt' and c.execute('SELECT 1 FROM dbo.'+TAG+'_marco WITH (READUNCOMMITTED) WHERE ini=? AND pid=?',INTERRUPT+1,child.pid).fetchone():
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
    first=launch('interrupt') if origin<=INTERRUPT else marks(c)[0][11]
    require(last(c)==max(origin,INTERRUPT),'rollback')
    for name,n in zip(('p1','p2','c','m','a'),(404000,400000,262500,600000,80000)):
        if origin<=INTERRUPT: require(c.execute('SELECT COUNT(*) FROM dbo.RL97_'+name).fetchone()[0]==n,'rollback_count')
    c.execute('IF NOT EXISTS(SELECT 1 FROM dbo.'+TAG+'_auditoria WHERE erro=-97) INSERT dbo.'+TAG+'_auditoria VALUES(?,-97,SYSUTCDATETIME())',INTERRUPT)
    split=now()
    second=launch('resume')
    end=now()
    samples.append(sample(c))
    require(marks(c)[:len(prior)]==prior,'prior_changed')
    result=dict(origin=origin,prior_pids=list(set(row[11] for row in prior)),seconds=round(end-start,4),resume=round(end-split,4),initial=samples[0],peak=list(map(max,zip(*samples))),final=samples[-1],samples=len(samples),pids=[first,second],fresh=fresh,limits=LIMITS,sha=os.environ['GITHUB_SHA'])
    emit(measured=result)
    before=marks(c)
    require(last(c)==TOTAL,'incomplete')
    c.execute('CREATE TABLE #fonte(seq int PRIMARY KEY,f01 nvarchar(256),f02 date,f03 nvarchar(256),f04 nvarchar(256),f05 nvarchar(256),f06 nvarchar(256),f07 nvarchar(256),f08 nvarchar(256),f09 nvarchar(256),f10 bit,f11 bit,f12 nvarchar(256),f13 nvarchar(256),f14 nvarchar(256),f15 nvarchar(256),f16 nvarchar(256),f17 nvarchar(256),f18 nvarchar(256))')
    for row in before: execute(c,row[0]-1,False)
    require(before==marks(c),'replay')
    result['replay']=True
    c.execute('INSERT dbo.'+TAG+'_resultado VALUES(1,?)',json.dumps(result))
def decide(size,stable,mem,pressure,log,ms):
    low,high,slow,k=LIMITS
    reason=int(mem<low or pressure==1)+2*int(log>=high)+4*int(ms>=slow)
    stable=stable+1 if not reason and ms*5<=slow*4 and log<=high-5 and mem*10>=low*11 else 0
    step=-1 if reason else int(stable>=k)
    return LEVELS[max(0,min(3,LEVELS.index(size)+step))],stable%k,reason
def verify(c):
    result=json.loads(c.execute('SELECT resultado FROM dbo.'+TAG+'_resultado WHERE id=1').fetchone()[0])
    emit(result=result)
    a,b=result['pids']
    require(a!=b and result['replay'] and list(LIMITS)==result['limits'],'trial')
    require([tuple(x) for x in c.execute('SELECT ultimo,erro FROM dbo.'+TAG+'_auditoria')]==[(INTERRUPT,-97)],'audit')
    end,expected,ok=0,25000,0
    counts,reasons=Counter(),Counter()
    up=down=0
    data=marks(c)
    for start,stop,size,nxt,stable,rows,mem,pressure,log,ms,reason,pid,ts in data:
        limit=INTERRUPT if end<INTERRUPT else TOTAL
        require(start==end+1 and stop==min(limit,end+size,(end//25000+1)*25000) and size==expected and rows>0 and (pid in result['prior_pids'] if end<result['origin'] else pid==(a if end<INTERRUPT else b)),'range')
        expected,ok,mask=decide(size,ok,mem,pressure,log,ms)
        require((nxt,stable,reason)==(expected,ok,mask),'decision')
        counts[size]+=1
        reasons[reason]+=1
        up+=int(nxt>size and stop<TOTAL)
        down+=int(nxt<size and stop<TOTAL)
        if start==INTERRUPT+1: emit(resumed_at=start,size=size)
        end=stop
    require(end==TOTAL,'end')
    emit(windows=sum(x[0]%25000==1 for x in data),read_ms=sum(x[9] for x in data),batches=counts,signals=reasons,up=up,down=down,min_free_mb=min(x[6] for x in data),max_log_pct=float(max(x[8] for x in data)),max_ms=max(x[9] for x in data))
    # Boundary tests of the exact SQL decision expression without touching persistent data.
    body=SQL[SQL.index(' SET @reason='):SQL.index(' INSERT dbo.'+TAG+'_marco')]
    for mem,pressure,log,ms,stable in [(500,0,30,20,0),(4096,1,30,20,0),(4096,0,85,20,0),(4096,0,30,500,0),(4096,0,30,20,2),(4096,0,82,20,2),(500,1,94,700,0)]:
        v=tuple(c.execute('DECLARE @mem int=?,@pressure int=?,@log int=?,@ms int=?,@ok int=?,@size int=10000,@next int,@reason int,@memMinMB int=?,@logMaxPct int=?,@leituraMaxMs int=?,@estaveis int=?; '+body+' SELECT @next,@ok,@reason',mem,pressure,log,ms,stable,*LIMITS).fetchone())
        require(v==decide(10000,stable,mem,pressure,log,ms),'boundary')
    # Independently recompute exact frequencies in another process/connection.
    c.timeout=420
    require(sum(row[5] for row in data)==sum(x[1] for x in PROOFS),'total')
    for table,expected,digest in PROOFS:
        h=hashlib.sha256()
        cur=c.execute('SELECT * FROM dbo.RL97_'+table+' ORDER BY f01,occ')
        count=0
        for row in cur:
            count+=1
            h.update(('|'.join('~' if val is None else str(int(val)) if isinstance(val,bool) else str(val) for val in row[:-1])+chr(10)).encode('ascii'))
        emit(table=table,count=count,digest=h.hexdigest(),match=h.hexdigest()==digest)
        require(count==expected and h.hexdigest()==digest,'digest')
    emit(validated=True,sql_tests=7,sha=os.environ['GITHUB_SHA'])
if __name__=='__main__':
    try:
        mode=sys.argv[1]
        if mode in ('benchmark','verify') and len(sys.argv)==2:
            if mode=='benchmark':
                with closing(connect()) as c:
                    require(c.execute("SELECT MIN(available_bytes) FROM sys.database_files f CROSS APPLY sys.dm_os_volume_stats(DB_ID(),f.file_id)").fetchone()[0]>3*1024**3,'space')
            for i in (1,):
                subprocess.run([sys.executable,'-I','-B',__file__,mode,str(i)],check=True)
            sys.exit(0)
        with closing(connect()) as db:
            if mode=='benchmark':bench(db)
            elif mode=='verify':verify(db)
            else:worker(db,mode)
    except Exception as e:
        emit(error=type(e).__name__,reason=str(e) if isinstance(e,RuntimeError) else '',codes=re.findall(r'\(([0-9]+)\)',str(e))[:6],line=sys.exc_info()[2].tb_next.tb_lineno if sys.exc_info()[2].tb_next else 0)
        sys.exit(1)
