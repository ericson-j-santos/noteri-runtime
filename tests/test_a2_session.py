import unittest,sys,tempfile,time,json
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scripts'))
import a2_identity as a
from cryptography.exceptions import InvalidSignature

class TestSession(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        host='NOTERI'
        self.sid='S-1-5-21-1-2-3-4'
        self.key=a.Ed25519PrivateKey.generate()
        self.root=Path(tmp.name).resolve()
        self.scope=dict(host=host,role=a.ROLES[host],root=str(self.root),account_sid=self.sid,operation='A2_ENROLL_IDENTITY')
        self.fields=dict(**self.scope,session_id='demo',session_validated=True,acl_verified=True,
             inventory_verified=True,independent_review=True,dedicated_account=True,issued=int(time.time()),expires=int(time.time())+100)
        self.sign()
        for name,value in [('ROOT',self.root),('_windows_identity',lambda:(host,self.sid)),('_read_authority',lambda:self.auth)]:
            p=patch.object(a,name,value)
            p.start()
            self.addCleanup(p.stop)
    def sign(self):
        payload=json.dumps(self.fields,sort_keys=True,separators=(',',':')).encode()
        self.auth=(self.key.public_key().public_bytes_raw(),payload,self.key.sign(b'PC24x7/enrollment/v1\0'+payload))
    def lease(self):
        return a.WindowsEnrollment().exclusive_enrollment(**self.scope)
    def test_lock(self):
        with self.lease() as g:
            with self.assertRaises(OSError):
                with self.lease():
                    self.fail()
            self.assertTrue(g.consume_once())
        self.assertFalse(g.consume_once())
        with self.lease() as g:
            self.assertFalse(g.consume_once())
    def test_bad_signature(self):
        self.auth=(*self.auth[:2],bytes(64))
        with self.assertRaises(InvalidSignature), self.lease():
            self.fail()
    def test_denials(self):
        for change in [dict(expires=0),dict(account_sid='wrong'),dict(host='other'),dict(acl_verified=False)]:
            with patch.dict(self.fields,change):
                self.sign()
                with self.assertRaises(PermissionError),self.lease():
                    self.fail()
    def test_revocation(self):
        with self.lease() as g:
            self.fields['session_id']='new'
            self.sign()
            self.assertFalse(g.consume_once())
