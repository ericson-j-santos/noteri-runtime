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
if __name__=="__main__":
    if os.environ.get("COMPUTERNAME","").lower()!=HOST or sys.argv[1:]!=["inspect"]:raise SystemExit(78)
    inspect()
