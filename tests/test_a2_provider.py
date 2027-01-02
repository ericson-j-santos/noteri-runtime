import unittest,time,hashlib,tempfile
from pathlib import Path
from unittest.mock import Mock,patch
from contextlib import nullcontext
import noteri_control_plane_watchdog as w
import noteri_watchdog_transactional_upgrade as u

class Provider(unittest.TestCase):
    def test_loader(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d).resolve()/'fixture.py'
            with patch.object(w,'require_noteri'),patch.object(w,'PROVIDER_FILE',p),patch.object(w,'_provider_pin') as pin:
                self.assertIsNone(w.protected_provider())
                p.write_text("raise AssertionError")
                pin.return_value='a'*64
                self.assertRaises(w.WatchdogError,w.protected_provider)
                p.write_text("MAINTENANCE_API=1")
                pin.return_value=hashlib.sha256(p.read_bytes()).hexdigest()
                self.assertRaises(w.WatchdogError,w.protected_provider)
                p.write_text("MAINTENANCE_API=1\nexclusive_snapshot=authorized_upgrade=lambda:None")
                pin.return_value=hashlib.sha256(p.read_bytes()).hexdigest()
                self.assertEqual(w.protected_provider().MAINTENANCE_API,1)

    def test_upgrade(self):
        a=Mock()
        a.watchdog.runtime_profile.return_value='NORMAL'
        req=u.Request('a'*40,'b'*64,'c'*40,'d'*64,'test-1705')
        provider=a.watchdog.protected_provider.return_value
        permit=Mock(verified=True,session_validated=True,exclusive=True,independent_review=True,
                    session_id='s',issued=time.time()-1,expires=time.time()+100)
        def grant(**kw):
            permit.scope=kw
            return nullcontext(permit)
        provider.authorized_upgrade.side_effect=grant
        with patch.object(u,'transact') as write:
            for attr,val in [('verified',False),('session_validated',False),('exclusive',False),
                             ('independent_review',False),('expires',0),('session_id','')]:
                with patch.object(permit,attr,val):
                    self.assertRaises(u.UpgradeBlocked,u.governed_upgrade,a,req,u.CONFIRM)
            permit.consume_once.return_value=False
            self.assertRaises(u.UpgradeBlocked,u.governed_upgrade,a,req,u.CONFIRM)
            write.assert_not_called()
            permit.consume_once.return_value=True
            u.governed_upgrade(a,req,u.CONFIRM)
            write.assert_called_once()
