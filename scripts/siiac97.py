import argparse, json, os, re, sqlite3, sys, uuid, subprocess, tempfile
from contextlib import closing
from collections import Counter

def conferir(consulta, origem, destino, marcos, auditoria, esperado, lotes, falhas):
    a,b = [Counter(tuple(r) for r in consulta('SELECT * FROM '+t)) for t in (origem,destino)]
    c = Counter(esperado)
    if a!=c or b!=c:
        raise ValueError(('origem divergente',a!=c,'faltantes',sum((c-b).values()),'excesso',sum((b-c).values())))
    if sorted(r[0] for r in consulta('SELECT lote FROM '+marcos))!=list(range(lotes)):
        raise ValueError('Marcos incorretos')
    if Counter(tuple(r) for r in consulta('SELECT lote,etapa FROM '+auditoria))!=Counter(falhas):
        raise ValueError('Auditoria divergente')
    return dict(linhas=sum(b.values()),repeticoes=sum(b.values())-len(b),faltantes=0,excedentes=0)


def executar(p, pasta, chave, fase, papel):
    sql=p.motor=='sqlserver'
    if sql:
        import pyodbc
        pyodbc.pooling=False
        if not all(re.fullmatch('SIIAC_LAB_[A-Za-z0-9_]{1,64}',n,re.I) for n in [p.origem,p.destino]) or p.origem.lower()==p.destino.lower():
            raise ValueError('Use duas bases SIIAC_LAB_ distintas')
        if not re.fullmatch('[A-Za-z0-9_]{1,100}',p.link) or not re.fullmatch('[A-Za-z0-9_]*',p.instancia):
            raise ValueError('Link ou instância inválidos')
        servidor='lpc:.'+('\\'+p.instancia if p.instancia else '')
        def abrir(base):
            return pyodbc.connect(f'DRIVER={{ODBC Driver {p.driver} for SQL Server}};SERVER={servidor};DATABASE={base};Trusted_Connection=yes;Encrypt=yes;TrustServerCertificate=yes;APP=SIIAC_LAB',autocommit=True,timeout=p.timeout)
        with closing(abrir(p.destino)) as db:
            db.timeout=p.timeout
            links=db.execute("""SELECT name FROM sys.servers WHERE is_linked=1 AND is_data_access_enabled=1 AND provider='MSOLEDBSQL' AND data_source IN ('localhost','.','(local)','127.0.0.1',@@SERVERNAME,'tcp:localhost','tcp:127.0.0.1','127.0.0.1,1433','localhost,1433',convert(nvarchar(128),SERVERPROPERTY('MachineName')))""").fetchall()
            if len(links)!=1: raise RuntimeError('ambiguous_link')
            link='['+links[0][0].replace(']',']]')+']'
            # A origem gera os dados no contexto da conta de leitura, sem DDL.
            digits='(VALUES '+','.join('('+str(k)+')' for k in range(10))+')'
            repeats='(VALUES '+','.join('('+str(k)+')' for k in range(p.repetir))+')'
            def fonte(lo,hi):
                q=f"""SELECT n contrato,n%7 motivo,1 tipo,2026 ano,n%11 unidade,
                CASE WHEN n%3=0 THEN NULL ELSE 8 END detalhe
                FROM (SELECT 1+a.x+10*b.x+100*c.x+1000*d.x+10000*e.x n
                  FROM {digits} a(x) CROSS JOIN {digits} b(x) CROSS JOIN {digits} c(x)
                  CROSS JOIN {digits} d(x) CROSS JOIN {digits} e(x)) t
                CROSS JOIN {repeats} r(x)
                WHERE n BETWEEN {lo} AND {hi} AND (n%2=0 OR r.x=0)
                AND EXISTS(SELECT 1 FROM [{p.origem}].sys.tables WHERE is_ms_shipped=0)"""
                return f"OPENQUERY({link},'{q}')"
            if db.execute('SELECT COUNT(*) FROM '+fonte(1,1)).fetchone()[0]!=1: raise RuntimeError('origin_invisible')
    else:
        def abrir(base):
            return sqlite3.connect(os.path.join(pasta,base+'.db'),isolation_level=None,timeout=p.timeout)
        remoto='fonte.'
    def destino():
        db=abrir(p.destino)
        if not sql: db.execute('ATTACH DATABASE ? AS fonte',(os.path.join(pasta,p.origem+'.db'),))
        else:
            db.timeout=p.timeout
            db.execute('SET XACT_ABORT ON')
        return db
    nome='R2_'+chave
    src=fonte(1,p.contratos) if sql else remoto+nome
    local='dbo.' if sql else ''
    dst,ck,aud=[local+nome+x for x in ('_dados','_marcos','_falhas')]
    begin='BEGIN TRANSACTION' if sql else 'BEGIN IMMEDIATE'
    total=(p.contratos+p.lote-1)//p.lote
    def esperado(lo,hi):
        return [(i,i%7,1,2026,i%11,None if i%3==0 else 8) for i in range(lo,hi+1) for _ in range(p.repetir if i%2==0 else 1)]
    def parar(etapa):
        if papel=='falha' and i==p.falhar_em and fase==etapa:
            os._exit(73)
    if sql and papel=='supervisor':
        with closing(abrir(p.destino)) as db:
            for base in (p.origem,p.destino):
                if not db.execute("SELECT 1 FROM sys.databases WHERE name=? AND database_id>4 AND state=0 AND is_read_only=0",(base,)).fetchone(): raise RuntimeError('lab_database_missing')
    if papel!='supervisor':
        with closing(destino()) as db:
            for i in range(total):
                if db.execute('SELECT lote FROM '+ck+' WHERE lote=?',(i,)).fetchone(): continue
                lo,hi=i*p.lote+1,min((i+1)*p.lote,p.contratos)
                cur=db.execute('SELECT * FROM '+fonte(lo,hi)+' ORDER BY contrato') if sql else db.execute('SELECT * FROM '+src+' WHERE contrato BETWEEN ? AND ? ORDER BY contrato',(lo,hi))
                primeira=cur.fetchone()
                parar('leitura')
                linhas=[tuple(primeira)]+[tuple(x) for x in cur.fetchall()]
                cur.close()
                if linhas!=esperado(lo,hi): raise ValueError('Fonte alterada')
                db.execute(begin)
                db.execute('INSERT INTO '+ck+' VALUES (?,?)',(i,os.getpid()))
                db.cursor().executemany('INSERT INTO '+dst+' VALUES (?,?,?,?,?,?)',linhas)
                parar('antes_commit')
                db.execute('COMMIT')
                parar('apos_commit')
        return
    dados=esperado(1,p.contratos)
    campos='(contrato int, motivo int, tipo int, ano int, unidade int, detalhe int NULL)'
    print(json.dumps(dict(chave=chave,fase=fase,motor=p.motor)),flush=True)
    if not sql:
        with closing(abrir(p.origem)) as db:
            db.execute('CREATE TABLE '+local+nome+campos)
            db.execute(begin)
            db.cursor().executemany('INSERT INTO '+local+nome+' VALUES (?,?,?,?,?,?)',dados)
            db.execute('COMMIT')
    with closing(destino()) as db:
        db.execute('CREATE TABLE '+dst+campos)
        db.execute('CREATE TABLE '+ck+' (lote int primary key, executor_pid bigint)')
        db.execute('CREATE TABLE '+aud+' (lote int primary key, etapa varchar(30))')
    def filho(modo):
        proc=subprocess.Popen([sys.executable,'-I','-B',os.path.abspath(__file__),*sys.argv[1:]],env=dict(os.environ,SIIAC_R2=json.dumps([pasta,chave,fase,modo])))
        try: rc=proc.wait(timeout=p.limite)
        except subprocess.TimeoutExpired:
            proc.kill(); proc.wait(); raise
        if rc!=(73 if modo=='falha' else 0): raise RuntimeError((modo,rc))
        return proc.pid
    anterior=filho('falha')
    confirmados=p.falhar_em+int(fase=='apos_commit')
    with closing(destino()) as db:
        marcos=dict(tuple(r) for r in db.execute('SELECT * FROM '+ck))
        if marcos!={i:anterior for i in range(confirmados)}: raise ValueError('Marco após queda')
        from collections import Counter
        if Counter(tuple(r) for r in db.execute('SELECT * FROM '+dst))!=Counter(esperado(1,min(p.contratos,confirmados*p.lote))): raise ValueError('Dados após queda')
        db.execute('INSERT INTO '+aud+' VALUES (?,?)',(p.falhar_em,fase))
    novo=filho('retomar')
    def validar():
        with closing(destino()) as db:
            if dict(tuple(r) for r in db.execute('SELECT * FROM '+ck))!={i:anterior if i<confirmados else novo for i in range(total)}: raise ValueError('Lotes regravados')
            return conferir(lambda q:db.execute(q).fetchall(),src,dst,ck,aud,dados,total,[(p.falhar_em,fase)])
    validar()
    replay=filho('repetir')
    if sql:
        with open(os.path.join(os.environ['RUNNER_TEMP'],'siiac97-'+os.environ['GITHUB_RUN_ID']+'-'+os.environ['GITHUB_RUN_ATTEMPT']+'.jsonl'),'a',encoding='ascii') as out:
            print(json.dumps([chave,fase,anterior,novo,replay,p.driver]),file=out)
    print(json.dumps(dict(pids=[anterior,novo,replay],confirmados=confirmados,retomados=total-confirmados,**validar())),flush=True)

def main():
    a=argparse.ArgumentParser()
    a.add_argument('--motor',choices=['sqlserver','sqlite'],default='sqlite')
    for k,v in dict(origem='SIIAC_Lab_RO',destino='SIIAC_Lab_Dest',link='SIIAC_LAB_LOCAL',instancia='').items(): a.add_argument('--'+k,default=v)
    a.add_argument('--driver',choices=['17','18'],default='18')
    for k,v in dict(contratos=1000,lote=100,repetir=3,falhar_em=4,timeout=15,limite=180).items(): a.add_argument('--'+k,type=int,default=v)
    if os.name=='nt':
        import pyodbc
        driver=next((v for v in ('18','17') if 'ODBC Driver '+v+' for SQL Server' in pyodbc.drivers()),None)
        if not driver: raise RuntimeError('missing_driver')
        a.set_defaults(motor='sqlserver',driver=driver)
    p=a.parse_args()
    if os.name=='nt' and p.motor!='sqlserver': raise ValueError('SQL required')
    if not (1<=p.lote<p.contratos<=100000 and 0<=p.falhar_em*p.lote<p.contratos and 1<=p.repetir<=20 and min(p.timeout,p.limite)>0): a.error('Parâmetros inválidos')
    if p.motor=="sqlite": p.origem,p.destino="origem","destino"
    if p.motor=='sqlserver':
        if os.environ.get('COMPUTERNAME','').lower()!='noteri' or os.getenv('GITHUB_REPOSITORY')!='ericson-j-santos/noteri-runtime':
            raise RuntimeError('wrong_target')
    if 'SIIAC_R2' in os.environ:
        args=json.loads(os.environ['SIIAC_R2'])
        if not re.fullmatch('[a-f0-9]{32}',args[1]) or args[3] not in ['falha','retomar','repetir']: raise ValueError()
        executar(p,*args)
    else:
        for fase in ['leitura','antes_commit','apos_commit']:
            with tempfile.TemporaryDirectory() as pasta:
                executar(p,pasta,uuid.uuid4().hex,fase,'supervisor')

if __name__=='__main__':
    try: main()
    except Exception as exc:
        print('LAB97',re.findall(r'\(([0-9]+)\)',str(exc))[:5])
        state=str(exc.args[0]) if exc.args else ''
        print('BLOCKED',type(exc).__name__,state if re.fullmatch('[A-Z0-9]{5}',state) else '',flush=True)
        sys.exit(1)
