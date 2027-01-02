import base64,json,time,tempfile,unittest,sys
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import pc24x7_session as p
import noteri_control_plane_watchdog as w
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

class ProviderTest(unittest.TestCase):
 def setUp(self):
    d=tempfile.TemporaryDirectory()
    self.addCleanup(d.cleanup)
    self.keys=[Ed25519PrivateKey.generate() for _ in range(2)]
    for name,value in [('ROOT',Path(d.name).resolve()),('keys',lambda:[k.public_key().public_bytes_raw() for k in self.keys])]:
        x=patch.object(p,name,value)
        x.start()
        self.addCleanup(x.stop)
    (p.ROOT/'reservations').mkdir()
    self.scope=dict(operation=p.UPGRADE,repository='ericson-j-santos/noteri-runtime',host='Noteri',restart=False,
        old_sha='a'*40,target_sha='b'*40,old_digest='a'*64,target_digest='b'*64,correlation_id='fixture-1')
    self.data=dict(scope=self.scope,host='Noteri',session_id='test',profile='NORMAL',kind='upgrade',
        session_validated=True,independent_review=True,issued=int(time.time()),expires=int(time.time())+100)
    self.sign()

 def sign(self):
    e=dict(payload=self.data)
    for k,n in zip(self.keys,['gateway','review954']):
        e[n]=base64.b64encode(k.sign(b'PC24x7/A2/v1/'+n.encode()+b'\0'+p.canonical(self.data))).decode()
    (p.ROOT/(self.data['kind']+'.json')).write_text(json.dumps(e))

 def test_once(self):
    with p.authorized_upgrade(**self.scope) as a:
        self.assertTrue(a.consume_once())
        self.assertRaises(FileExistsError,a.consume_once)
    self.assertRaises(PermissionError,a.consume_once)

 def test_parallel(self):
    with p.authorized_upgrade(**self.scope):
        with self.assertRaises(OSError):
            with p.authorized_upgrade(**self.scope):
                self.fail()

 def test_expired(self):
    self.data['expires']=0
    self.sign()
    self.assertRaises(PermissionError,p.read_grant,'upgrade')

 def test_wrong_key(self):
    self.keys[1]=Ed25519PrivateKey.generate()
    self.assertRaises(InvalidSignature,p.read_grant,'upgrade')

 def test_repeat_key(self):
    self.keys[1]=self.keys[0]
    self.assertRaises(PermissionError,p.read_grant,'upgrade')

 def test_change(self):
    with p.authorized_upgrade(**self.scope) as a:
        self.data['session_id']='other'
        self.sign()
        self.assertRaises(PermissionError,a.consume_once)

 def test_pair(self):
    r=dict(id=p.RUN,head_sha=p.HEAD,path='.github/workflows/ci.yml',status='queued',run_attempt=2)
    ids=dict(Linux=164786997750,Windows=164786997434)
    jobs=[dict(id=i,name=w.NAMES1705[s],run_id=p.RUN,status='queued',head_sha=p.HEAD,run_attempt=2,
         labels=['self-hosted',s,'isolated-ci']) for s,i in ids.items()]
    x=dict(verified=True,isolated=True,complete=True,exactJobAdmission=True,pending=False,hosted=False,cost=0,count=0,localCount=0)
    self.data.update(kind='snapshot',repository=p.REPO,run=r,jobs=jobs,approval=dict(attempt=2,jobs=ids),inventory={s:x for s in ids})
    self.sign()
    with patch.object(w,'runtime_profile',return_value='NORMAL'),patch.object(w,'require_noteri',return_value='Noteri'),patch.object(w,'_next1705',0):
        self.assertEqual(w.maintain1705(p),{s:'await_independent_readback' for s in ids})
        w._next1705=0
        self.assertEqual(w.maintain1705(p),{s:'blocked' for s in ids})
        self.assertEqual(len(list((p.ROOT/'reservations') .glob('*.json'))),2)
