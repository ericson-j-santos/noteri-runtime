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
        remoto=f'[{p.link}].[{p.origem}].dbo.'
        with closing(abrir(p.destino)) as db:
            db.timeout=p.timeout
            linha=db.execute('SELECT @@SERVERNAME, data_source FROM sys.servers WHERE is_linked=1 AND is_data_access_enabled=1 AND name=?',(p.link,)).fetchone()
            if not linha or not linha[0] or linha[0].lower()!=linha[1].lower(): raise ValueError('Exigido vínculo local pelo nome exato')
            if db.execute(f"SELECT name FROM [{p.link}].[master].sys.servers WHERE server_id=0").fetchone()[0]!=linha[0]: raise ValueError('Destino remoto divergente')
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
    src=remoto+nome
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
            if not db.execute("SELECT 1 FROM "+remoto.replace('dbo.','sys.')+"objects WHERE 1=0").description: raise RuntimeError('link')
    if papel!='supervisor':
        with closing(destino()) as db:
            for i in range(total):
                if db.execute('SELECT lote FROM '+ck+' WHERE lote=?',(i,)).fetchone(): continue
                lo,hi=i*p.lote+1,min((i+1)*p.lote,p.contratos)
                cur=db.execute('SELECT * FROM '+src+' WHERE contrato BETWEEN ? AND ? ORDER BY contrato',(lo,hi))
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
    for k,v in dict(origem='SIIAC_LAB_ORIGEM',destino='SIIAC_LAB_DESTINO',link='SIIAC_LAB_LOCAL',instancia='').items(): a.add_argument('--'+k,default=v)
    a.add_argument('--driver',choices=['17','18'],default='18')
    for k,v in dict(contratos=1000,lote=100,repetir=3,falhar_em=4,timeout=15,limite=180).items(): a.add_argument('--'+k,type=int,default=v)
    if os.name=='nt':
        import pyodbc
        if 'SIIAC_R2' not in os.environ:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r'SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL') as reg:
                for index in range(winreg.QueryInfoKey(reg)[1]):
                    inst=winreg.EnumValue(reg,index)[0]
                    if not re.fullmatch('[A-Za-z0-9_]+',inst): continue
                    server='lpc:.'+('\\'+inst if inst!='MSSQLSERVER' else '')
                    for v in ['18','17']:
                        if 'ODBC Driver '+v+' for SQL Server' not in pyodbc.drivers(): continue
                        try:
                            with closing(pyodbc.connect('DRIVER={ODBC Driver '+v+' for SQL Server};SERVER='+server+';DATABASE=master;Trusted_Connection=yes;Encrypt=yes;TrustServerCertificate=yes',timeout=5,autocommit=True)) as test:
                                print('PROBE',index,v,'default',inst=='MSSQLSERVER','rights',tuple(test.execute("SELECT HAS_PERMS_BY_NAME(NULL,NULL,'CREATE ANY DATABASE'),HAS_PERMS_BY_NAME(NULL,NULL,'ALTER ANY LINKED SERVER'),IS_SRVROLEMEMBER('sysadmin')").fetchone()),'bases',tuple(test.execute("SELECT COUNT(*),COUNT(CASE WHEN name in ('SIIAC_LAB_ORIGEM','SIIAC_LAB_DESTINO') THEN 1 END) FROM sys.databases WHERE name LIKE 'SIIAC[_]LAB%'").fetchone()),'local_links',tuple(test.execute("SELECT COUNT(*),COUNT(CASE WHEN name='SIIAC_LAB_LOCAL' THEN 1 END) FROM sys.servers WHERE is_linked=1 AND data_source=@@SERVERNAME").fetchone()))
                        except pyodbc.Error as ex:
                            print('PROBE',index,v,ex.args[0][:5],re.findall(r'\(([0-9]+)\)',str(ex))[:3])
            raise RuntimeError('probe_only')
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
        print('BLOCKED',type(exc).__name__,str(exc) if type(exc) is RuntimeError else '',flush=True)
        sys.exit(1)
