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
                reason = 'BLOCKED_OTHER_SOURCE'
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
    fixed = {'ALREADY_CURRENT_PROFILE_MISSING':'ALREADY_CURRENT_PROFILE_MISSING','ALREADY_CURRENT_OTHER_SOURCE':'ALREADY_CURRENT_OTHER_SOURCE','ALREADY_CURRENT_VALIDATION_MISMATCH':'ALREADY_CURRENT_VALIDATION_MISMATCH','ALREADY_CURRENT_REVERIFY_REQUIRED':'ALREADY_CURRENT_REVERIFY_REQUIRED','BLOCKED_OTHER_SOURCE':'BLOCKED_OTHER_SOURCE','ROLLBACK_NOT_ATTEMPTED':'ROLLBACK_NOT_ATTEMPTED','ROLLBACK_RESTORED':'ROLLBACK_RESTORED','ROLLBACK_UNKNOWN':'ROLLBACK_UNKNOWN','LEGACY_PREFLIGHT_REFUSED':'LEGACY_PREFLIGHT_REFUSED','UNKNOWN_RECEIPT':'UNKNOWN_RECEIPT','CHANGED_DURING_READ':'CHANGED_DURING_READ','V2_SOURCE':'V2_SOURCE','V2_PROFILE':'V2_PROFILE','V2_HOST':'V2_HOST','V2_ROOT':'V2_ROOT','V2_HEAD':'V2_HEAD','LEGACY_RECEIPT_STATE_INVALID': 'LEGACY_RECEIPT_STATE_INVALID', 'LEGACY_MANIFEST_STATE_INVALID': 'LEGACY_MANIFEST_STATE_INVALID', 'LEGACY_RECEIPT_CHANGED': 'LEGACY_RECEIPT_CHANGED', 'LEGACY_MANIFEST_CHANGED': 'LEGACY_MANIFEST_CHANGED', 'HOST_READ_FAILED': 'HOST_READ_FAILED', 'INSTALL_ROOT_INVALID': 'INSTALL_ROOT_INVALID', 'NOTERI_WINDOWS_REQUIRED': 'NOTERI_WINDOWS_REQUIRED', 'FILE_CHANGED': 'FILE_CHANGED', 'FILE_NOT_CONFINED': 'FILE_NOT_CONFINED', 'JSON_INVALID': 'JSON_INVALID', 'BACKUP_REFERENCE_INVALID': 'BACKUP_REFERENCE_INVALID', 'PATH_OUTSIDE_INSTALL_ROOT': 'PATH_OUTSIDE_INSTALL_ROOT', 'estado v2 anterior invalido': 'V2_STATE', 'conjunto v2 anterior divergente': 'V2_SET'}
    if reason.startswith('arquivo v2 anterior divergente: '):
        return 'V2_FILE'
    if reason.startswith('metadado v2 anterior invalido: '):
        return 'V2_METADATA'
    return fixed.get(reason, 'UNCLASSIFIED')


def main() -> int:
    try:
        print(json.dumps(inventory(), sort_keys=True))
        return 0
    except Exception as exc:
        reason = str(exc) if isinstance(
            exc, (refresh.RefreshError, legacy.PinInventoryBlocked)
        ) else "HOST_READ_FAILED"
        print(json.dumps({
            "result": "NOTERI_GATEWAY_UPDATE_PREFLIGHT_BLOCKED",
            "reason": safe_reason(reason),
        }, sort_keys=True))
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
