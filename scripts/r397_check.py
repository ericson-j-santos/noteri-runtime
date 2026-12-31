import os,json,pyodbc
from contextlib import closing
if os.getenv('COMPUTERNAME','').lower()!='noteri': raise RuntimeError()
pyodbc.pooling=False
with closing(pyodbc.connect('DRIVER={ODBC Driver 18 for SQL Server};SERVER=lpc:.;DATABASE=SIIAC_Lab_Dest;Trusted_Connection=yes;Encrypt=yes;TrustServerCertificate=yes',autocommit=True,timeout=10)) as c:
    c.timeout=90
    r=tuple(c.execute("""
    WITH n AS (SELECT 1 i UNION ALL SELECT i+1 FROM n WHERE i<100000),
    expected AS (SELECT i contrato,i%7 motivo,1 tipo,2026 ano,i%11 unidade,CASE WHEN i%3=0 THEN NULL ELSE 8 END detalhe,CASE WHEN i%2=1 THEN 1 ELSE 3 END qtd FROM n),
    actual AS (SELECT contrato,motivo,tipo,ano,unidade,detalhe,COUNT(*) qtd FROM dbo.R397_dados GROUP BY contrato,motivo,tipo,ano,unidade,detalhe),
    missing AS (SELECT * FROM expected EXCEPT SELECT * FROM actual),
    extra AS (SELECT * FROM actual EXCEPT SELECT * FROM expected)
    SELECT (SELECT COUNT(*) FROM missing),(SELECT COUNT(*) FROM extra),COUNT(DISTINCT contrato),SUM(qtd),SUM(qtd-1) FROM actual OPTION(MAXRECURSION 0)
    """).fetchone())
    m=list(map(tuple,c.execute('SELECT lote,linhas,pid FROM dbo.R397_marco ORDER BY lote')))
    a=list(map(tuple,c.execute('SELECT lote,erro FROM dbo.R397_auditoria WHERE erro=-97')))
    if r!=(0,0,100000,200000,100000) or [x[:2] for x in m]!=[(i,10000) for i in range(1,21)] or a!=[(9,-97)] or len({x[2] for x in m[:8]})!=1 or len({x[2] for x in m[8:]})!=1 or m[0][2]==m[-1][2]: raise RuntimeError('readback_failed')
    print('BENCH97',json.dumps(dict(readback=r,marks=len(m),audit=a,pids=[m[0][2],m[-1][2]],sha=os.environ['GITHUB_SHA'])))
