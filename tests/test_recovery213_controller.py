"""Exercise the actual controller without dependencies on the dedicated validator."""
import hashlib
import importlib.util
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from types import SimpleNamespace

P = Path(__file__).resolve().parents[1] / "scripts" / "noteri_gateway_refresh.py"
S = importlib.util.spec_from_file_location("controller_recovery213", P)
m = importlib.util.module_from_spec(S)
sys.modules[S.name] = m
S.loader.exec_module(m)


class Recovery213Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp_path = Path(temp.name)

    def patch(self, obj, name, value):
        change = patch.object(obj, name, value)
        change.start()
        self.addCleanup(change.stop)

    def test_recovery213_hash_guard(self):
        tmp_path = self.tmp_path
        p = tmp_path / "scripts"
        p.mkdir()
        file = p / "fixture.py"
        file.write_bytes(b"verified")
        self.patch(m, "RECOVERY_FILES", {file.name: hashlib.sha256(file.read_bytes()).hexdigest()})
        m.verify_recovery_files(tmp_path)
        file.write_bytes(b"changed")
        with self.assertRaisesRegex(m.RefreshError, "RECOVERY_SOURCE_CHANGED"):
            m.verify_recovery_files(tmp_path)


    def test_recovery213_replay_blocked(self):
        with self.assertRaisesRegex(m.RefreshError, "RECOVERY_HOST_OR_ATTEMPT"):
            m.governed_recovery_213(m.EXPECTED_WORKFLOW_REPOSITORY, "a"*40, 1, 2, None, None)


    def test_recovery213_requires_independent_result_and_specific_grant(self):
        tmp_path = self.tmp_path
        files = tmp_path / "scripts"
        files.mkdir()
        path = files / "recover_noteri_gateway_journal.py"
        path.touch()
        module = SimpleNamespace(__file__=str(path), BINDING_213=m.RECOVERY_BINDING, SOURCE_213=m.RULES_COMMIT)
        module.bootstrap = module.updater = module
        self.patch(m, "os", SimpleNamespace(name="nt"))
        self.patch(m.socket, "gethostname", lambda: "Noteri")
        self.patch(m, "verify_recovery_files", lambda root: None)
        auth = object.__new__(m.RecoveryAuthority213)
        auth.verify_independent_run = lambda *scope: False
        args = (m.EXPECTED_WORKFLOW_REPOSITORY, "a"*40, 1, 1, module, auth)
        with self.assertRaisesRegex(m.RefreshError, "RECOVERY_VALIDATOR_REQUIRED"):
            m.governed_recovery_213(*args)
        auth.verify_independent_run = lambda *scope: True
        auth.verify_session_grant = lambda *scope: scope[-1] == "allowed"
        def simulate(root, permit):
            digest = m.RECOVERY_FILES[path.name]
            self.assertFalse(permit("other", digest, "allowed"))
            self.assertFalse(permit(m.RECOVERY_BINDING, "bad", "allowed"))
            self.assertFalse(permit(m.RECOVERY_BINDING, digest, "wrong"))
            self.assertTrue(permit(m.RECOVERY_BINDING, digest, "allowed"))
            return {"simulated": True}
        module.recover_213 = simulate
        self.assertTrue(m.governed_recovery_213(*args) == {"simulated": True})


    def test_recovery213_session_and_independent_receipt(self):
        tmp_path = self.tmp_path
        scope = (m.EXPECTED_WORKFLOW_REPOSITORY, "b"*40, 101, 1, m.RECOVERY_REV, m.RECOVERY_BINDING)
        run = dict(id=99, head_sha=scope[1], repository={"full_name": scope[0]},
                   path=".github/workflows/noteri-command-gateway-refresh.yml",
                   head_branch="repair/noteri42-far4025-rc3-13a41985", event="workflow_dispatch",
                   run_attempt=1, status="completed", conclusion="success", actor={"login":"ericson-j-santos"})
        job = dict(name="validate213", runner_id=22, status="completed", conclusion="success",
                   labels=["self-hosted","Linux","X64","far4025-independent-validator"],
                   run_id=99, head_sha=scope[1], steps=[dict(name="Verify recovery and controller in isolation",
                   status="completed", conclusion="success")])
        state = dict(status="materialized", session_id="test", reserved_worktree=str(tmp_path))
        gateway = SimpleNamespace(enforce_session=lambda *a, risk: state if risk == 2 else {})
        auth = m.RecoveryAuthority213(gateway, {"require_session_bootstrap":True}, "test", tmp_path,
            lambda url: {"jobs":[job],"total_count":1} if "jobs?" in url else run, 99, 22,
            lambda **kw: kw["transaction_id"] == "a"*32 and kw["validation_run"] == 99)
        args = (*scope, m.RECOVERY_FILES["recover_noteri_gateway_journal.py"])
        self.assertTrue(auth.verify_session_grant(*args, "a"*32))
        self.assertFalse(auth.verify_session_grant(*args, "b"*32))
        for obj, key, value in [(state,"status","reserved"),(job,"runner_id",21),
                (run,"run_attempt",2),(run,"head_sha","c"*40),(job,"steps",[]),(job,"conclusion","skipped")]:
            old, obj[key] = obj[key], value
            self.assertFalse(auth.verify_session_grant(*args, "a"*32))
            obj[key] = old


class Archive213IntegrationTests(unittest.TestCase):
    def test_candidate_matches_scope(self):
        from contextlib import ExitStack
        repo=P.parents[1]
        root=repo/"_candidate"
        with ExitStack() as stack:
            stack.enter_context(patch.object(sys,"path",[str(P.parent),*sys.path]))
            import noteri_archive213 as a
            if not (root/".git").exists():
                self.assertNotEqual(__import__("os").getenv("GITHUB_JOB"),"validate213")
                self.skipTest("Requires the pinned independent workflow checkout")
            tmp=Path(stack.enter_context(tempfile.TemporaryDirectory())).resolve()
            rec=a.candidate(tmp,root)
            self.assertEqual(rec.BINDING_213,m.RECOVERY_BINDING)
            self.assertEqual(rec.SOURCE_213,m.RULES_COMMIT)
            self.assertEqual(rec.sha256_file(Path(rec.__file__)),a.DIGEST)
            self.assertEqual(hashlib.sha256("|".join(("FAR4025-213-v1",*rec.RECONCILED_213,
                                                      rec.POLICY_213)).encode()).hexdigest(),m.RECOVERY_BINDING)
