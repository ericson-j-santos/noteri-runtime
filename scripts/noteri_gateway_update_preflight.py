#!/usr/bin/env python3
"""Read-only classifier for the governed Noteri Gateway update path."""
from __future__ import annotations

import json
import os
import socket

import noteri_gateway_legacy_pin_inventory as legacy
import noteri_gateway_refresh as refresh


def inventory() -> dict[str, object]:
    if os.name != "nt" or socket.gethostname().casefold() != refresh.EXPECTED_HOST.casefold():
        raise refresh.RefreshError("NOTERI_WINDOWS_REQUIRED")
    current = refresh.read_update_receipt()
    if current is not None and current[0].get("result") == "HOST_UPDATE_OK":
        try:
            verified = refresh.verify_previous_v2_receipt(current[0])
        except refresh.RefreshError as exc:
            if str(exc) != "estado v2 anterior invalido":
                raise
            r = current[0]
            source = r.get("source_commit")
            if not isinstance(source, str) or not refresh.HEAD_RE.fullmatch(source):
                raise refresh.RefreshError("V2_SOURCE") from None
            if str(r.get("host", "")).casefold() != refresh.EXPECTED_HOST.casefold():
                raise refresh.RefreshError("V2_HOST") from None
            if not refresh._same_path(refresh.Path(str(r.get("install_root", ""))), refresh.INSTALL_ROOT):
                raise refresh.RefreshError("V2_ROOT") from None
            if r.get("validation_head") != source:
                raise refresh.RefreshError("V2_HEAD") from None
            if r.get("noteri_wsl_inventory_profile") is not True:
                raise refresh.RefreshError("V2_PROFILE") from None
            raise
        return {
            "result": "NOTERI_GATEWAY_UPDATE_PREFLIGHT",
            "update_mode": "standard_v2",
            "source_commit": verified["source_commit"],
            "receipt_sha256": verified["receipt_sha256"],
            "manifest_sha256": None,
            "installation_authorized": False,
            "managed_runtime_changed": False,
        }
    try:
        legacy_report = legacy.inventory(refresh.INSTALL_ROOT)
    except legacy.PinInventoryBlocked as exc:
        if str(exc) != 'LEGACY_RECEIPT_STATE_INVALID':
            raise
        reread = refresh.read_update_receipt()
        if not current or not reread or current[1] != reread[1]:
            raise refresh.RefreshError('CHANGED_DURING_READ') from None
        rec = current[0]
        result = rec.get('result')
        reason = 'UNKNOWN_RECEIPT'
        if result == 'HOST_UPDATE_ALREADY_CURRENT_VERIFIED':
            if rec.get('source_commit') != rec.get('validation_head'):
                reason = 'ALREADY_CURRENT_VALIDATION_MISMATCH'
            elif rec.get('noteri_wsl_inventory_profile') is not True:
                reason = 'ALREADY_CURRENT_PROFILE_MISSING'
            elif rec.get('source_commit') != refresh.RULES_COMMIT:
                reason = 'ALREADY_CURRENT_OTHER_SOURCE'
            else:
                reason = 'ALREADY_CURRENT_REVERIFY_REQUIRED'
        elif result == 'HOST_UPDATE_BLOCKED':
            if rec.get('source_commit') != legacy.LEGACY_SOURCE_COMMIT:
                phase = rec.get('phase')
                if phase not in ["self_verification","acquire_update_lock","recover_transaction_journal","read_previous_receipt","verify_legacy_v1_live_state","replay_reconciliation","legacy_v2_existing_stage_readback","download_bundle","idempotent_readback","write_success_receipt","prepare_snapshot","verify_new_v2_snapshot","archive_original_legacy_receipt","legacy_v2_stage_only_preflight","persist_stage_only_receipt","replaceability_preflight","write_transaction_journal","install_runtime","validate_control_plane","finalize_transaction_journal"]:
                    phase = 'unknown'
                state = ('UNTOUCHED' if rec.get('mutation_started') is False else
                         'RESTORED' if rec.get('rollback_succeeded') is True else 'UNCERTAIN')
                source = ('PIN' if rec.get('source_commit') == refresh.RULES_COMMIT else
                          'MAIN' if rec.get('source_commit') == '8b1314b304b4a2f4ae1ea5d21da1f8b0225ac294' else 'OTHER')
                failure = rec.get('failure') or {}
                err = 'DENIED' if isinstance(failure, dict) and (failure.get('winerror') == 5 or failure.get('type') == 'PermissionError') else 'UNCLASSIFIED'
                raise refresh.RefreshError('BLOCKED_OTHER_SOURCE',phase.upper(),state,source,err) from None
            elif rec.get('rollback_attempted') is not True:
                reason = 'ROLLBACK_NOT_ATTEMPTED'
            elif rec.get('rollback_succeeded') is True:
                reason = 'ROLLBACK_RESTORED'
            else:
                reason = 'ROLLBACK_UNKNOWN'
        elif result == 'HOST_UPDATE_LEGACY_PREFLIGHT_BLOCKED':
            reason = 'LEGACY_PREFLIGHT_REFUSED'
        raise refresh.RefreshError(reason) from None
    return {
        "result": "NOTERI_GATEWAY_UPDATE_PREFLIGHT",
        "update_mode": "legacy_v1_rebaseline",
        "source_commit": legacy.LEGACY_SOURCE_COMMIT,
        "receipt_sha256": legacy_report["receipt_sha256"],
        "manifest_sha256": legacy_report["manifest_sha256"],
        "installation_authorized": False,
        "managed_runtime_changed": False,
    }



def safe_reason(reason):
    fixed = {'STATE_INVALID':'STATE_INVALID','ALREADY_CURRENT_PROFILE_MISSING':'ALREADY_CURRENT_PROFILE_MISSING','ALREADY_CURRENT_OTHER_SOURCE':'ALREADY_CURRENT_OTHER_SOURCE','ALREADY_CURRENT_VALIDATION_MISMATCH':'ALREADY_CURRENT_VALIDATION_MISMATCH','ALREADY_CURRENT_REVERIFY_REQUIRED':'ALREADY_CURRENT_REVERIFY_REQUIRED','BLOCKED_OTHER_SOURCE':'BLOCKED_OTHER_SOURCE','ROLLBACK_NOT_ATTEMPTED':'ROLLBACK_NOT_ATTEMPTED','ROLLBACK_RESTORED':'ROLLBACK_RESTORED','ROLLBACK_UNKNOWN':'ROLLBACK_UNKNOWN','LEGACY_PREFLIGHT_REFUSED':'LEGACY_PREFLIGHT_REFUSED','UNKNOWN_RECEIPT':'UNKNOWN_RECEIPT','CHANGED_DURING_READ':'CHANGED_DURING_READ','V2_SOURCE':'V2_SOURCE','V2_PROFILE':'V2_PROFILE','V2_HOST':'V2_HOST','V2_ROOT':'V2_ROOT','V2_HEAD':'V2_HEAD','LEGACY_RECEIPT_STATE_INVALID': 'LEGACY_RECEIPT_STATE_INVALID', 'LEGACY_MANIFEST_STATE_INVALID': 'LEGACY_MANIFEST_STATE_INVALID', 'LEGACY_RECEIPT_CHANGED': 'LEGACY_RECEIPT_CHANGED', 'LEGACY_MANIFEST_CHANGED': 'LEGACY_MANIFEST_CHANGED', 'HOST_READ_FAILED': 'HOST_READ_FAILED', 'INSTALL_ROOT_INVALID': 'INSTALL_ROOT_INVALID', 'NOTERI_WINDOWS_REQUIRED': 'NOTERI_WINDOWS_REQUIRED', 'FILE_CHANGED': 'FILE_CHANGED', 'FILE_NOT_CONFINED': 'FILE_NOT_CONFINED', 'JSON_INVALID': 'JSON_INVALID', 'BACKUP_REFERENCE_INVALID': 'BACKUP_REFERENCE_INVALID', 'PATH_OUTSIDE_INSTALL_ROOT': 'PATH_OUTSIDE_INSTALL_ROOT', 'estado v2 anterior invalido': 'V2_STATE', 'conjunto v2 anterior divergente': 'V2_SET'}
    if reason.startswith('arquivo v2 anterior divergente: '):
        return 'V2_FILE'
    if reason.startswith('metadado v2 anterior invalido: '):
        return 'V2_METADATA'
    return fixed.get(reason, 'UNCLASSIFIED')


# Verified by separate digest calculation from Noteri run 52843523751.
# Evidence only. No journal move, update admission or receipt promotion.
RECONCILED_213 = ('acfe8fa8977852e40ec37d14eec6d8777c75e1abe52466e1ecf49ed69d3b69e9',
                  '828f70beec83ea4a7961c417c17f3865d117fc98a3f453aa4327e92651ae3dd4',
                  'f2109d779e1c0f3cb7f7aeb65ebce9738b644ba2d3fd332fa147af9d9d663ade')
BINDING_213 = '39cb29a91878e3fe747c80c460c79cc56c73e61d14734e4847604a08b867396e'


def recovery_profile_213(binding, journal):
    """Identify the restored incident only. No mutation or update authority."""
    if not isinstance(journal, dict) or set(journal) != {
            'version','transaction_id','source_commit','backup_dir','prepared_at'}:
        return 'TX213_SCHEMA'
    if type(journal['version']) is not int or journal['version'] != 1:
        return 'TX213_VERSION'
    if not isinstance(journal['prepared_at'], str) or not journal['prepared_at'].strip():
        return 'TX213_TIMESTAMP'
    if binding != '9d627fb25b440610c4ce68acf763c087a06dff90836ab80780cc670ae38e4359':
        import re
        if not isinstance(binding, str) or not re.fullmatch('[0-9a-f]{64}', binding):
            return 'TX213_INVALID'
        # A fingerprint for comparing observations only. Never a write authorization.
        return 'TX213_BINDING_' + binding
    return 'MATCH213_POLICY_ONLY'


def witness_213(root, manifest_path, previous):
    """Reread confined inputs in reverse order. Only return digests."""
    import hashlib
    paths = (root / 'update-receipt.json', manifest_path, root / 'update-transaction.json')
    observed = []
    for path in reversed(paths):
        if legacy._reparse(path.parent) or legacy._reparse(path) or path.resolve(strict=True) != path:
            return 'DRIFT'
        if path.stat().st_size > legacy.MAX_JSON_BYTES or not path.is_file():
            return 'DRIFT'
        with path.open('rb') as stream:
            payload = stream.read(legacy.MAX_JSON_BYTES + 1)
        if len(payload) > legacy.MAX_JSON_BYTES:
            return 'DRIFT'
        observed.insert(0, hashlib.new('sha256', payload).hexdigest())
    if tuple(observed) != previous:
        return 'DRIFT'
    if previous == RECONCILED_213:
        return 'TX213_CONFIRMED_READONLY'
    return 'TX213_PROOF_' + '_'.join(observed)


def reconcile_readonly():
    import hashlib
    import sys
    from pathlib import Path
    root = refresh.INSTALL_ROOT
    stage = 'RECEIPT'
    try:
        rec, pin = legacy._read_json(root, root / 'update-receipt.json')
        if (rec.get('result') != 'HOST_UPDATE_BLOCKED' or rec.get('rollback_succeeded') is not True
                or rec.get('rollback_attempted') is not True):
            return 'RECEIPT_STATE'
        stage = 'BACKUP'
        backup = Path(rec['backup_dir'])
        if not legacy.BACKUP_NAME.fullmatch(backup.name) or backup.parent != root or legacy._reparse(backup):
            return 'BACKUP_REFERENCE'
        stage = 'MANIFEST'
        path = backup / 'rollback-manifest.json'
        manifest, digest = legacy._read_json(root, path)
        if set(manifest['entries']) != legacy.MANAGED_FILES or manifest.get('version') != 2:
            return 'SCHEMA'
        stage = 'FILES'
        def compare():
            count = 0
            for name, item in manifest['entries'].items():
                if item['existed'] is True:
                    for folder, rel in [(root,name),(backup,'files/'+name)]:
                        f = refresh.confined_regular_file(folder,rel,label='managed')
                        if (f.stat().st_size != item['previous_size'] or
                                refresh.sha256_file(f) != item['previous_sha256']):
                            return False
                    count += 1
                else:
                    refresh.verify_absent_confined(root,name,label='managed')
            return count == 7
        if not compare():
            return 'FILE_MISMATCH'
        stage = 'SOURCE'
        scripts = Path(os.environ['GITHUB_WORKSPACE']) / '_rules' / 'scripts'
        for name, sha in {"recover_noteri_gateway_journal.py":"081f99b8cfb1ff348cc4d3038bb0ca3e60138e46","install_command_gateway_host.py":"a5500c9f67e6bcb69a888f8441c22066e0cdef92","update_command_gateway_host.py":"eea7da1b9aa8e4021ce45ec9cd6a13b6226bdeae"}.items():
            raw = (scripts/name).read_bytes().replace(b'\r\n',b'\n')
            if hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest() != sha:
                return 'SOURCE_MISMATCH'
        sys.path.insert(0,str(scripts))
        import update_command_gateway_host as updater
        if any(Path(mod.__file__).resolve().parent != scripts.resolve() for mod in (updater,updater.bootstrap)):
            return 'SOURCE_MISMATCH'
        stage = 'METADATA'
        state = updater.reconcile_runtime(root,backup)
        stage = 'READBACK'
        if (not compare() or legacy._read_json(root,root/'update-receipt.json')[1] != pin
                or legacy._read_json(root,path)[1] != digest):
            return 'DRIFT'
        if not state['previous_state'] or set(state['entries']) != legacy.MANAGED_FILES:
            return 'METADATA_MISMATCH'
        stage = 'ARCHIVE'
        import recover_noteri_gateway_journal as official
        if Path(official.__file__).resolve().parent != scripts.resolve():
            return 'SOURCE_MISMATCH'
        if pin != official.PRIMARY_RECEIPT_SHA256 or digest != official.ROLLBACK_V2_SHA256:
            if (legacy._read_json(root,root/'update-receipt.json')[1] != pin or
                    legacy._read_json(root,path)[1] != digest):
                return 'DRIFT'
            detail = rec.get('failure') or {}
            error = detail.get('os_error') or {}
            component = {'bin/session_launcher.py':'LAUNCHER','bin/session_preflight.py':'PREFLIGHT',
                         'bin/command_gateway.py':'GATEWAY','config/policy.json':'POLICY',
                         'bin/session_bootstrap.py':'BOOTSTRAP','bin/runner_version_preflight.py':'RUNNER',
                         'bin/host_health_check.py':'HEALTH'}.get(detail.get('destination'),'UNKNOWN')
            operation = 'ACTIVATE' if detail.get('operation') == 'activate_stage' else 'OTHER'
            status = 'DENIED' if error.get('winerror') == 5 else 'UNKNOWN'
            origin = {'6f1dbb0a3c769f2c31ffa3b97ad57576f26ac27f':'NOV16',
                      '289e3f6d25f8ab81127abfc0ede2cda174c5735e':'NOV19'}.get(rec.get('source_commit'),'OTHER')
            identity = ('BOTH' if pin != official.PRIMARY_RECEIPT_SHA256 and digest != official.ROLLBACK_V2_SHA256
                        else 'RECEIPT' if pin != official.PRIMARY_RECEIPT_SHA256 else 'MANIFEST')
            journal = 'PRESENT' if official._lexists(root/'update-transaction.json') else 'ABSENT'
            stage = 'ACCESS'
            with official.ExistingUpdateLock(root / 'update.lock'):
                target = refresh.confined_regular_file(root,'config/policy.json',label='policy')
                before = updater.bootstrap._windows_persisted_file_state(target)
                access = 'OPEN'
                try:
                    updater._windows_delete_access_probe(target,'config/policy.json')
                except updater.RuntimeReplaceabilityError as exc:
                    access = {5:'DENIED',32:'SHARING',33:'LOCKED'}.get(getattr(exc.os_error,'winerror',None),'UNKNOWN')
                attr = 'READONLY' if updater._target_is_read_only(target) else 'NORMAL'
                j, jpin = legacy._read_json(root,root/'update-transaction.json')
                match = (j.get('transaction_id') == rec.get('transaction_id') and
                         j.get('backup_dir') == rec.get('backup_dir') and
                         j.get('source_commit') == rec.get('source_commit') and
                         official.TRANSACTION_ID.fullmatch(str(j.get('transaction_id',''))) and
                         refresh.HEAD_RE.fullmatch(str(j.get('source_commit',''))))
                if (not compare() or before != updater.bootstrap._windows_persisted_file_state(target)
                        or legacy._read_json(root,root/'update-transaction.json')[1] != jpin
                        or legacy._read_json(root,root/'update-receipt.json')[1] != pin
                        or legacy._read_json(root,path)[1] != digest):
                    return 'DRIFT'
                stage = 'CANONICAL'
                payload = (scripts.parent/'MANIFEST.json').read_bytes().replace(b'\r\n',b'\n')
                if hashlib.sha256(payload).hexdigest() != refresh.MANIFEST_SHA256:
                    return 'SOURCE_MISMATCH'
                expected = refresh.canonical_files(payload)
                # Pinned Rules #213 6861aa7b2dc22d3866bd394a47bd45d89dd2ecea. Six other manifest entries identical.
                expected['config/policy.json'].update(sha256='b4c0c7d31602aa154c6198a826529d45283f7315f4a0e592477503b6d085c815',size=3210)
                same = set()
                for key, item in expected.items():
                    live = refresh.confined_regular_file(root,key,label='managed')
                    old = manifest['entries'][key]
                    if (live.stat().st_size == item['size'] == old['previous_size']
                            and refresh.sha256_file(live) == item['sha256'] == old['previous_sha256']
                            and updater.bootstrap._windows_path_matches_persisted_state(live,old['previous_windows_state'])):
                        same.add(key)
                if not compare() or legacy._read_json(root,root/'update-receipt.json')[1]!=pin:
                    return 'DRIFT'
                if legacy._read_json(root,root/'update-transaction.json')[1]!=jpin or legacy._read_json(root,path)[1]!=digest:
                    return 'DRIFT'
                if (match and j.get('version') == 1 and rec.get('mutation_started') is True
                        and rec.get('phase') == 'install_runtime' and rec.get('source_commit') == '8b1314b304b4a2f4ae1ea5d21da1f8b0225ac294'
                        and same == legacy.MANAGED_FILES - {'config/policy.json'}
                        and attr == 'NORMAL' and access == 'OPEN'):
                    archived = 'recovered-update-transaction-' + j['transaction_id'] + '.json'
                    if any(official._lexists(b/archived) for b in root.iterdir()
                           if b.name.startswith('backup-') and not legacy._reparse(b) and b.is_dir()):
                        return 'ARCHIVE_COUNT'
                    if not updater.reconcile_runtime(root,backup)['previous_state']:
                        return 'DRIFT'
                    if (legacy._read_json(root,root/'update-receipt.json')[1]!=pin or
                            legacy._read_json(root,root/'update-transaction.json')[1]!=jpin or
                            legacy._read_json(root,path)[1]!=digest):
                        return 'DRIFT'
                    binding = hashlib.sha256(('FAR4025-213-v1|' + pin + '|' + digest + '|' + jpin +
                                              '|' + expected['config/policy.json']['sha256']).encode('ascii')).hexdigest()
                    result = recovery_profile_213(binding, j)
                    if result.startswith('TX213_BINDING_'):
                        proof = witness_213(root, path, (pin, digest, jpin))
                        if proof == 'TX213_CONFIRMED_READONLY' and binding != BINDING_213:
                            return 'DRIFT'
                        return proof
                    return result
                incident = {'50227f5817504ca4b328a962a076d673':'NOV12',
                            '557db8454c36420694ee6d74cec16a1a':'NOV19'}.get(rec.get('transaction_id'),'OTHER')
                return '_'.join(('RULES213',incident,str(len(same)), 'SAME' if 'config/policy.json' in same else 'CHANGE',
                                 'SAME' if 'bin/command_gateway.py' in same else 'CHANGE',
                                 attr,access,'BOUND' if match else 'UNBOUND'))
        root = official._canonical_install_root(root)
        with official.ExistingUpdateLock(root / 'update.lock'):
            if official._lexists(root / 'update-transaction.json'):
                return 'ACTIVE_JOURNAL'
            files = [f for b in root.iterdir() if legacy.BACKUP_NAME.fullmatch(b.name)
                     and not legacy._reparse(b) and b.is_dir() for f in b.iterdir()
                     if f.name.startswith('recovered-update-transaction-') and f.name.endswith('.json')]
            if len(files) != 1 or files[0].parent != backup:
                return 'ARCHIVE_COUNT'
            stage = 'INSPECTION'
            first = official._inspect(root, files[0])
            second = official._inspect(root, files[0])
            if first != second or Path(first.archive) != files[0] or official._lexists(root/'update-transaction.json'):
                return 'DRIFT'
            return 'ARCHIVE_AND_SEVEN_VERIFIED'
    except Exception:
        return 'ERROR_'+stage


def main() -> int:
    try:
        print(json.dumps(inventory(), sort_keys=True))
        return 0
    except Exception as exc:
        reason = str(exc) if isinstance(
            exc, (refresh.RefreshError, legacy.PinInventoryBlocked)
        ) else "HOST_READ_FAILED"
        details = {}
        if isinstance(exc, refresh.RefreshError) and len(exc.args) == 5 and exc.args[0] == 'BLOCKED_OTHER_SOURCE':
            reason = exc.args[0]
            details = dict(zip(('phase','state','source','failure'),exc.args[1:]))
        proof = reconcile_readonly() if reason == "BLOCKED_OTHER_SOURCE" else "SKIPPED"
        if proof == "TX213_CONFIRMED_READONLY":
            details.update(next_action="REQUIRE_INDEPENDENT_VALIDATE213_AND_WRITE_GRANT",
                           write_authorized=False)
        elif proof == "ARCHIVE_AND_SEVEN_VERIFIED":
            details.update(next_action="VERIFY_ARCHIVE_INDEPENDENTLY", write_authorized=False)
        print(json.dumps({
            **details,
            "reconciliation": proof,
            "result": "NOTERI_GATEWAY_UPDATE_PREFLIGHT_BLOCKED",
            "reason": safe_reason(reason),
        }, sort_keys=True))
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
