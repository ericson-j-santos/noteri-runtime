"""Physical boot test #97. Power control is separate from this script."""
import os,sys,time,ctypes,datetime
from pathlib import Path
from contextlib import closing
sys.path.insert(0,str(Path(__file__).resolve().parent))
import siiac_r71 as lab

# 01 Parameters
lab.TAG="R7197Boot"
lab.TASK="SIIAC-R7197Boot"
MINIMUM=600000
# 02 Processing
def proof(mode):
    lab.check(os.getenv('COMPUTERNAME','').lower()==lab.HOST,'host')
    if mode=='prepare':
        lab.setup(True)
    r=lab.runtime()
    t=r.T
    with closing(r.connect()) as c:
        r.guard(c)
        r.validate(c)
        lab.check(r.scalar(c,"SELECT COUNT(*) FROM sys.dm_server_services WHERE startup_type_desc='Automatic' AND status_desc='Running' AND servicename LIKE 'SQL Server%'")>=2,"automatic")
        lab.check(r.scalar(c,"SELECT command FROM msdb.dbo.sysjobsteps s JOIN msdb.dbo.sysjobs j ON s.job_id=j.job_id WHERE j.name=? AND j.enabled=1",lab.TASK).replace("\r","")==lab.sql_step(r),"job drift")
        for _ in range(100):
            phase=r.scalar(c,f"SELECT phase FROM {t}control")
            if phase==("LOADED" if mode=="verify" else "BOOT_TEST"):break
            time.sleep(3)
        row=c.execute(f"SELECT pos,boot,instant FROM {t}events WHERE kind='boot_ready'").fetchone()
        lab.check(row and MINIMUM<=row[0]<r.N,'no durable marker')
        p,old,instant=row
        tick=ctypes.windll.kernel32.GetTickCount64
        tick.restype=ctypes.c_ulonglong
        boot=datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)-datetime.timedelta(milliseconds=tick())
        print('BOOT',phase,p,old,instant,boot,flush=True)
        if mode!='verify':
            lab.check(phase=='BOOT_TEST' and abs((boot-old).total_seconds())<30 and r.position(c)==p and r.scalar(c,f"SELECT COUNT(*) FROM {t}contracts")==p,'checkpoint')
            lab.check(r.scalar(c,f"SELECT DATEDIFF(second,SYSUTCDATETIME(),deadline) FROM {t}control")>900,'window')
            print('BOOT_READY_7197')
            return
        lab.check(phase=='LOADED' and boot>instant and (boot-old).total_seconds()>60,'no new boot')
        resume=c.execute(f"SELECT TOP 1 pos,boot,instant FROM {t}events WHERE kind='start' AND instant>? ORDER BY id",instant).fetchone()
        lab.check(resume and resume[0]==p and abs((resume[1]-boot).total_seconds())<30,'restart')
        first=c.execute(f"SELECT TOP 1 lo,hi,instant FROM {t}batch WHERE hi>? ORDER BY hi",p).fetchone()
        lab.check(first and first[0]==p+1 and first[2]>=resume[2],'first batch')
        print('BOOT_PROOF',p,first[0],resume[2],first[2],flush=True)
    lab.finish()
if __name__=='__main__':
    lab.check(sys.argv[1] in ('prepare','ready','verify'),'mode')
    proof(sys.argv[1])
