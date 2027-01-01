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

def capacity():
    import pyodbc, subprocess
    with closing(pyodbc.connect("DRIVER={ODBC Driver 18 for SQL Server};SERVER=lpc:.;DATABASE=SIIAC_Lab_Dest;Trusted_Connection=yes;Encrypt=yes;TrustServerCertificate=yes",timeout=10)) as db:
        x=list(db.execute("SELECT IS_SRVROLEMEMBER('sysadmin'),CONVERT(int,SERVERPROPERTY('EngineEdition')),(SELECT COUNT(*) FROM msdb.dbo.sysjobs WHERE name='SIIAC-R7197')").fetchone())
        y=[list(z) for z in db.execute("SELECT LEFT(servicename,17),startup_type_desc,status_desc FROM sys.dm_server_services")]
    def query(*args):
        return subprocess.run(args,capture_output=True).stdout.lower()
    print(json.dumps(dict(sql=x,services=y,shutdown=b'seshutdownprivilege' in query('whoami','/priv'),runner=b'actions.runner' in query('sc.exe','query','type=','service','state=','all','bufsize=','1000000'),task=TASK.lower().encode() in query('schtasks','/query','/fo','csv'),session=bool(os.getenv('SESSIONNAME')),interactive=bool(ctypes.windll.user32.GetShellWindow()))))
if __name__=="__main__":
    if os.environ.get("COMPUTERNAME","").lower()!=HOST:raise SystemExit(78)
    {"capacity":capacity,"inspect":inspect}[sys.argv[1]]()
