"""Read-only check from new sessions. No imports from loader."""
import os, re, json, sys
from collections import Counter
from contextlib import closing

def check(rows, marks, audit, phase, old, new):
    expected=Counter()
    for n in range(1,1001):
        expected[(n,n%7,1,2026,n%11,8 if n%3 else None)]=1 if n%2 else 3
    if Counter(map(tuple,rows))!=expected: raise ValueError('frequency')
    stop=5 if phase=='apos_commit' else 4
    if sorted(map(tuple,marks))!=[(n,old if n<stop else new) for n in range(10)]: raise ValueError('marks')
    if list(map(tuple,audit))!=[(4,phase)]: raise ValueError('audit')

def main():
    import pyodbc
    pyodbc.pooling=False
    if os.environ['COMPUTERNAME'].lower()!='noteri': raise ValueError()
    with open(os.path.join(os.environ['RUNNER_TEMP'],'siiac97-'+os.environ['GITHUB_RUN_ID']+'-'+os.environ['GITHUB_RUN_ATTEMPT']+'.jsonl'),encoding='ascii') as f:
        tests=[json.loads(line) for line in f]
    if [t[1] for t in tests]!=['leitura','antes_commit','apos_commit'] or len({t[0] for t in tests})!=3: raise ValueError()
    for key,phase,old,new,replay,v in tests:
        if not re.fullmatch('[0-9a-f]{32}',key) or v not in ['17','18'] or len({old,new,replay})!=3: raise ValueError()
        for base in ('RO','Dest'):
            with closing(pyodbc.connect('DRIVER={ODBC Driver '+v+' for SQL Server};SERVER=lpc:.;DATABASE=SIIAC_Lab_'+base+';Trusted_Connection=yes;Encrypt=yes;TrustServerCertificate=yes',timeout=10,autocommit=True)) as db:
                db.timeout=15
                def read(suffix):
                    return db.execute('SELECT * FROM dbo.R2_'+key+suffix).fetchall()
                if base=='RO':
                    if not db.execute('SELECT COUNT(*) FROM sys.tables WHERE is_ms_shipped=0').fetchone()[0]: raise ValueError()
                    source=db.execute("""WITH n AS (SELECT 1 i UNION ALL SELECT i+1 FROM n WHERE i<1000)
                        SELECT i,i%7,1,2026,i%11,CASE WHEN i%3=0 THEN NULL ELSE 8 END
                        FROM n CROSS JOIN (VALUES (1),(2),(3)) r(k) WHERE i%2=0 OR k=1
                        OPTION (MAXRECURSION 1000)""").fetchall()
                else:
                    rows=read('_dados')
                    if Counter(map(tuple,source))!=Counter(map(tuple,rows)): raise ValueError('origin')
                    check(rows,read('_marcos'),read('_falhas'),phase,old,new)
        print('SQL_READBACK_OK',key,phase,old,new,replay,2000,os.environ['GITHUB_SHA'])
if __name__=='__main__':
    try: main()
    except Exception as exc:
        print('BLOCKED',type(exc).__name__)
        sys.exit(1)
