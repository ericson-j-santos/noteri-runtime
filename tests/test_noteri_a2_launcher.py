import sys, unittest, tempfile, json,time
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import noteri_a2_launcher as a
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

class TestA2(unittest.TestCase):
 def setUp(self):
    d=tempfile.TemporaryDirectory()
    self.addCleanup(d.cleanup)
    root=Path(d.name).resolve()
    p=patch.multiple(a,ROOT=root,BUNDLE=root/'EnrollmentA2')
    p.start()
    self.addCleanup(p.stop)
    src=Path(a.__file__).parent
    self.items={n:a.checked(src/n,h) for n,h in a.FILES.items()}
    self.items[a.LAUNCHER]=Path(a.__file__).read_bytes()
 def test_replay(self):
    self.assertTrue(a.stage(self.items)['changed'])
    self.assertFalse(a.stage(self.items)['changed'])
    self.assertEqual(a.module('noteri_admin_actuator.py').A2_OPERATION,a.OP)
 def test_conflict(self):
    a.BUNDLE.mkdir()
    file=a.BUNDLE/'a2_identity.py'
    file.write_bytes(b'other')
    self.assertRaises(PermissionError,a.stage,self.items)
    self.assertEqual(file.read_bytes(),b'other')
    self.assertFalse((a.BUNDLE/'noteri_admin_actuator.py').exists())
 def test_signature(self):
    a.stage(self.items)
    m=a.module('a2_identity.py')
    m.ROOT=a.ROOT/'Maintenance'
    m._account_sid=lambda:'S-1-5-21-1-2-3-4'
    key=Ed25519PrivateKey.generate()
    data=dict(session_id='test',host='NOTERI',role='GatewayPublicKey',operation=a.OP,account_sid=m._account_sid(),
        root=str(m.ROOT),issued=int(time.time()),expires=int(time.time())+120,session_validated=True,
        dedicated_account=True,acl_verified=True,inventory_verified=True,independent_review=True)
    def grant():
        b=json.dumps(data,sort_keys=True,separators=(',',':')).encode()
        return key.public_key().public_bytes_raw(),b,key.sign(b'PC24x7/enrollment/v1\0'+b)
    m._read_authority=grant
    a.verify_request(m)
    for k,v in [('expires',0),('independent_review',False),('host','DESKTOP-PDQK954')]:
        with patch.dict(data,{k:v}):
            self.assertRaises(PermissionError,a.verify_request,m)
    m._read_authority=lambda:(*grant()[:2],bytes(64))
    self.assertRaises(InvalidSignature,a.verify_request,m)
