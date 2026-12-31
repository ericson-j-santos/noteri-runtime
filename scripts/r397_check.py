import os,json,pyodbc
from contextlib import closing
if os.getenv('COMPUTERNAME','').lower()!='noteri': raise RuntimeError()
pyodbc.pooling=False
with closing(pyodbc.connect('DRIVER={ODBC Driver 18 for SQL Server};SERVER=lpc:.;DATABASE=SIIAC_Lab_Dest;Trusted_Connection=yes;Encrypt=yes;TrustServerCertificate=yes',autocommit=True,timeout=10)) as c:
    c.timeout=90
    from collections import Counter
    import time
    started=time.perf_counter()
    wanted=Counter()
    for i in range(1,100001):
        wanted[(i,i%7,1,2026,i%11,None if i%3==0 else 8)]=3 if i%2==0 else 1
    actual=Counter(tuple(row) for row in c.execute('SELECT contrato,motivo,tipo,ano,unidade,detalhe FROM dbo.R397_dados'))
    r=(sum((wanted-actual).values()),sum((actual-wanted).values()),len({k[0] for k in actual}),sum(actual.values()),sum(n-1 for n in actual.values()))
    print('BENCH97',json.dumps(dict(validation_seconds=round(time.perf_counter()-started,4),counts=r)))
    m=list(map(tuple,c.execute('SELECT lote,linhas,pid FROM dbo.R397_marco ORDER BY lote')))
    a=list(map(tuple,c.execute('SELECT lote,erro FROM dbo.R397_auditoria WHERE erro=-97')))
    if r!=(0,0,100000,200000,100000) or [x[:2] for x in m]!=[(i,10000) for i in range(1,21)] or a!=[(9,-97)] or len({x[2] for x in m[:8]})!=1 or len({x[2] for x in m[8:]})!=1 or m[0][2]==m[-1][2]: raise RuntimeError('readback_failed')
    print('BENCH97',json.dumps(dict(readback=r,marks=len(m),audit=a,pids=[m[0][2],m[-1][2]],sha=os.environ['GITHUB_SHA'])))
