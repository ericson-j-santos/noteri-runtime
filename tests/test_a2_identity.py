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
