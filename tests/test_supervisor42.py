import unittest, sys, subprocess
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import noteri_watchdog_transactional_upgrade as wd

class Upgrade42(unittest.TestCase):
    old=Path("old root/scripts/watch.py")
    new=Path("new root/scripts/watch.py")
    runner=Path("runner")
    def task(self):
        args=subprocess.list2cmdline([str(self.old),"watch","--runner-home",str(self.runner)])
        return f'''<?xml version="1.0" encoding="UTF-16"?>
<Task xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><Triggers><BootTrigger/></Triggers><Principals><Principal><UserId>S-1-5-21</UserId><LogonType>S4U</LogonType></Principal></Principals><Actions><Exec><Command>python.exe</Command><Arguments>{args}</Arguments><WorkingDirectory>{self.old.parent}</WorkingDirectory></Exec></Actions></Task>'''.encode()
    def test_round_trip(self):
        out=wd.updated_task_xml(self.task(),self.old,self.new,self.runner)
        self.assertIn(b"new root/scripts",out)
        self.assertTrue(wd.same_xml(self.task(),wd.updated_task_xml(out,self.new,self.old,self.runner)))
    def test_bad_dir(self):
        with self.assertRaises(wd.UpgradeBlocked):
            wd.updated_task_xml(self.task().replace(b"old root/scripts</",b"other</"),self.old,self.new,self.runner)
    def test_extra_action(self):
        with self.assertRaises(wd.UpgradeBlocked):
            wd.updated_task_xml(self.task().replace(b"</Actions>",b"<Exec/></Actions>"),self.old,self.new,self.runner)
