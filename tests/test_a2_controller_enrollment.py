from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption
import unittest,sys
from pathlib import Path
from unittest.mock import patch,Mock
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import noteri_admin_actuator as controller

class Enrollment(unittest.TestCase):
    def invoke(self, session):
        return controller.execute("A2_ENROLL_IDENTITY",session=session)

    def test_denied(self):
        with patch.object(controller.socket,"gethostname",return_value="NOTERI"):
            for bad in ({},{"session_validated":True}):
                self.assertRaises(PermissionError,self.invoke,bad)
        with patch.object(controller.socket,"gethostname",return_value="other"):
            self.assertRaises(PermissionError,self.invoke,Mock())

    def test_dispatch(self):
        from types import SimpleNamespace
        from contextlib import nullcontext
        import ctypes,time,tempfile,os
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder).resolve()
            session=Mock()
            sid="S-1-5-21-100-200-300-400"
            def lease(**kw):
                return nullcontext(SimpleNamespace(**kw,session_validated=True,dedicated_account=True,
                    acl_verified=True,inventory_verified=True,independent_review=True,session_id="test",
                    issued=time.time()-1,expires=time.time()+60,consume_once=lambda:True))
            session.exclusive_enrollment.side_effect=lease
            # Substitute only Windows interfaces and local protected storage.
            from cryptography.fernet import Fernet
            cipher=Fernet(Fernet.generate_key())
            win=SimpleNamespace(CryptProtectData=lambda x,*a:cipher.encrypt(x),
                                CryptUnprotectData=lambda x,*a:(None,cipher.decrypt(x)))
            real_exec=exec
            def simulate(code,env):
                real_exec(code,env)
                env.update(WindowsEnrollment=lambda:session,ROOT=root,_account_sid=lambda:sid,os=SimpleNamespace(name="nt",fsync=os.fsync,urandom=os.urandom))
            with patch.object(controller.socket,"gethostname",return_value="NOTERI"),patch.object(
                    controller,"exec",simulate,create=True),patch.object(controller,"os",SimpleNamespace(name="nt")),patch.dict(sys.modules,win32crypt=win),patch.object(
                    ctypes,"windll",SimpleNamespace(shell32=SimpleNamespace(IsUserAnAdmin=lambda:True)),create=True):
                one=self.invoke(None)
                two=self.invoke(None)
                self.assertTrue(one["created"])
                self.assertFalse(two["created"])
                self.assertEqual(one["public"],two["public"])
                self.assertEqual(one["role"],"GatewayPublicKey")
