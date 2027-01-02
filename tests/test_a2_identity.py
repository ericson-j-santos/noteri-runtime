import tempfile,unittest,sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from a2_identity import _enroll, ROLES
from cryptography.fernet import Fernet,InvalidToken

class Identity(unittest.TestCase):
    def test_local(self):
        with tempfile.TemporaryDirectory() as root:
            directory=Path(root).resolve()
            f=Fernet(Fernet.generate_key())
            def enroll(role):
                return _enroll(directory,role,f.encrypt,f.decrypt)
            a,b=ROLES.values()
            first=enroll(a)
            self.assertTrue(first["created"])
            again=enroll(a)
            self.assertFalse(again["created"])
            self.assertEqual(first["public"],again["public"])
            self.assertNotEqual(first["public"],enroll(b)["public"])
            before=(directory/(a+".dpapi")).read_bytes()
            other=Fernet(Fernet.generate_key())
            self.assertRaises(InvalidToken,_enroll,directory,a,other.encrypt,other.decrypt)
            self.assertEqual(before,(directory/(a+".dpapi")).read_bytes())

    def test_scope(self):
        from types import SimpleNamespace
        from a2_identity import _admit, ROOT
        sid="S-1-5-21-100-200-300-400"
        for host,role in ROLES.items():
            grant=dict(host=host,role=role,account_sid=sid,root=str(ROOT),operation="A2_ENROLL_IDENTITY",
                session_validated=True,dedicated_account=True,acl_verified=True,inventory_verified=True,
                independent_review=True,session_id="test",issued=100,expires=200)
            _admit(SimpleNamespace(**grant),host,sid,150)
            for key,bad in [('account_sid',sid+'1'),('role','other'),('operation','other'),
                            ('expires',150),('issued',160),('expires',401),('acl_verified',False),
                            ('independent_review',False),('session_id','')]:
                with self.subTest(host=host,key=key):
                    self.assertRaises(PermissionError,_admit,SimpleNamespace(**{**grant,key:bad}),host,sid,150)
