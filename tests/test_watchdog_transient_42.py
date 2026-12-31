from unittest.mock import patch
import subprocess
from scripts import noteri_control_plane_watchdog as w
def test_transient():
    for code in [32,33,121,170,None]:
        e=OSError('private')
        e.winerror=code
        if code is None: e=subprocess.TimeoutExpired('private',20)
        with patch.object(w,'cycle',side_effect=[e,{'ok':True}]),patch.object(w.time,'sleep'),patch.object(w,'runtime_root',return_value=w.Path('.')),patch.object(w,'atomic_json') as log:
            assert w.guarded_cycle(w.Path('.'))['ok']
            assert 'private' not in str(log.call_args)
def test_stop():
    for e,n in [(PermissionError(),1),(ValueError(),1),(subprocess.TimeoutExpired('cmd',20),3)]:
        with patch.object(w,'cycle',side_effect=e) as c,patch.object(w.time,'sleep'),patch.object(w,'runtime_root',return_value=w.Path('.')),patch.object(w,'atomic_json'):
            try:w.guarded_cycle(w.Path('.'))
            except type(e):pass
            else:raise AssertionError()
            assert c.call_count==n
def test_failed_probe():
    with patch.object(w,'tasklist_path'),patch.object(w.subprocess,'run',return_value=subprocess.CompletedProcess([],1)):
        try:w.runner_running()
        except w.WatchdogError:return
        raise AssertionError()
