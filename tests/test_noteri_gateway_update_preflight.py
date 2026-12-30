from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path


SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
P = SCRIPTS / "noteri_gateway_update_preflight.py"
SPEC = importlib.util.spec_from_file_location("noteri_gateway_update_preflight", P)
preflight = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(preflight)


def test_v2_inventory_is_read_only_and_non_promoting(monkeypatch):
    receipt = {"result": "HOST_UPDATE_OK"}
    monkeypatch.setattr(preflight.os, "name", "nt")
    monkeypatch.setattr(preflight.socket, "gethostname", lambda: "Noteri")
    monkeypatch.setattr(preflight.refresh, "read_update_receipt", lambda: (receipt, b"x"))
    monkeypatch.setattr(
        preflight.refresh,
        "verify_previous_v2_receipt",
        lambda value: {
            "source_commit": "1" * 40,
            "receipt_sha256": "a" * 64,
            "files": {},
        },
    )
    report = preflight.inventory()
    assert report == {
        "result": "NOTERI_GATEWAY_UPDATE_PREFLIGHT",
        "update_mode": "standard_v2",
        "source_commit": "1" * 40,
        "receipt_sha256": "a" * 64,
        "manifest_sha256": None,
        "installation_authorized": False,
        "managed_runtime_changed": False,
    }


def test_legacy_inventory_is_reused_without_authorizing_install(monkeypatch):
    monkeypatch.setattr(preflight.os, "name", "nt")
    monkeypatch.setattr(preflight.socket, "gethostname", lambda: "Noteri")
    monkeypatch.setattr(preflight.refresh, "read_update_receipt", lambda: None)
    monkeypatch.setattr(
        preflight.legacy,
        "inventory",
        lambda _root: {"receipt_sha256": "a" * 64, "manifest_sha256": "b" * 64},
    )
    report = preflight.inventory()
    assert report["update_mode"] == "legacy_v1_rebaseline"
    assert report["installation_authorized"] is False
    assert report["managed_runtime_changed"] is False


def test_main_fails_closed_with_sanitized_reason(monkeypatch, capsys):
    monkeypatch.setattr(
        preflight, "inventory", lambda: (_ for _ in ()).throw(
            preflight.refresh.RefreshError("STATE_INVALID")
        )
    )
    assert preflight.main() == 3
    assert json.loads(capsys.readouterr().out)["reason"] == "STATE_INVALID"


def test_213_separates_drift_without_promoting_or_exposing_fields():
    inspect = preflight.recovery_profile_213
    j = dict(version=1, transaction_id="private", source_commit="private",
             backup_dir="private", prepared_at="private")
    pin = "9d627fb25b440610c4ce68acf763c087a06dff90836ab80780cc670ae38e4359"
    assert inspect(pin, j) == "MATCH213_POLICY_ONLY"
    assert inspect(pin, dict(j, extra=True)) == "TX213_SCHEMA"
    assert inspect(pin, dict(j, version=True)) == "TX213_VERSION"
    assert inspect(pin, dict(j, prepared_at=" ")) == "TX213_TIMESTAMP"
    assert inspect("private", j) == "TX213_INVALID"
    assert inspect("a"*64, j) == "TX213_BINDING_" + "a"*64


def test_witness_is_ordered_and_rejects_file_change(tmp_path):
    import hashlib
    root = tmp_path.resolve()
    manifest = root / "rollback-manifest.json"
    paths = [root / "update-receipt.json", manifest, root / "update-transaction.json"]
    for i, path in enumerate(paths):
        path.write_bytes(str(i).encode())
    pins = tuple(hashlib.sha256(p.read_bytes()).hexdigest() for p in paths)
    assert preflight.witness_213(root, manifest, pins) == "TX213_PROOF_" + "_".join(pins)
    for p in paths:
        old = p.read_bytes()
        p.write_bytes(b"changed")
        assert preflight.witness_213(root, manifest, pins) == "DRIFT"
        p.write_bytes(old)


def test_confirmed_fingerprint_is_not_update_permission():
    import hashlib
    policy = 'b4c0c7d31602aa154c6198a826529d45283f7315f4a0e592477503b6d085c815'
    raw = '|'.join(('FAR4025-213-v1', *preflight.RECONCILED_213, policy))
    assert hashlib.sha256(raw.encode('ascii')).hexdigest() == preflight.BINDING_213
    assert preflight.BINDING_213.startswith('39cb29a9')


def test_reconciliation_is_never_a_write_grant(monkeypatch,capsys):
    def blocked():
        raise preflight.refresh.RefreshError("BLOCKED_OTHER_SOURCE","UNKNOWN","UNCERTAIN","OTHER","DENIED")
    monkeypatch.setattr(preflight,"inventory",blocked)
    for proof,action in [("TX213_CONFIRMED_READONLY","REQUIRE_INDEPENDENT_VALIDATE213_AND_WRITE_GRANT"),
                         ("ARCHIVE_AND_SEVEN_VERIFIED","VERIFY_ARCHIVE_INDEPENDENTLY"),("DRIFT",None)]:
        monkeypatch.setattr(preflight,"reconcile_readonly",lambda:proof)
        assert preflight.main()==3
        out=json.loads(capsys.readouterr().out)
        assert out["reason"]=="BLOCKED_OTHER_SOURCE"
        assert out.get("next_action")==action and not out.get("write_authorized")
