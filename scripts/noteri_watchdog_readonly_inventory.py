#!/usr/bin/env python3
"""Inventário sem mutação do watchdog persistente e do Qwen já instalado no Noteri.

Apenas capacidade Risk1: não instala, não escreve, não executa inferência,
não altera o perfil e não reserva runner. Sessão/Gateway externos obrigatórios.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import socket
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import noteri_control_plane_watchdog as watchdog
import noteri_control_plane_watchdog_uac_launcher as launcher

CONFIRM = "INVENTORY-NOTERI-WATCHDOG-READONLY"
MODEL_NAME = "qwen2.5-coder:7b"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
CORRELATION_RE = re.compile(r"^[A-Za-z0-9._:-]{12,128}$")
MAX_METADATA_BYTES = 32 * 1024
MAX_MODEL_RESPONSE_BYTES = 256 * 1024
MAX_RELEASE_BYTES = 1024 * 1024
MAX_TASK_XML_BYTES = 128 * 1024


class InventoryError(RuntimeError):
    pass


def require_identity(*, host: str, platform: str) -> None:
    if host.casefold() != "noteri" or platform != "nt":
        raise InventoryError("HOST_NOT_AUTHORIZED")


def checkout_sha(root: Path) -> str:
    result = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=root, capture_output=True,
        text=True, check=False, timeout=6,
    )
    value = result.stdout.strip().lower()
    if result.returncode != 0 or not SHA_RE.fullmatch(value):
        raise InventoryError("SOURCE_SHA_UNAVAILABLE")
    return value


def safe_metadata(path: Path) -> dict[str, Any]:
    runtime = path.parent
    if launcher._path_is_redirect(runtime) or launcher._path_is_redirect(path):
        raise InventoryError("METADATA_REDIRECTED")
    if not path.is_file():
        raise InventoryError("METADATA_MISSING")
    if path.stat().st_size > MAX_METADATA_BYTES:
        raise InventoryError("METADATA_TOO_LARGE")
    try:
        value = json.loads(path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeError, ValueError) as exc:
        raise InventoryError("METADATA_INVALID") from exc
    if not isinstance(value, dict):
        raise InventoryError("METADATA_INVALID")
    return value


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def read_model_tags() -> dict[str, Any]:
    """GET fixo somente no loopback; sem proxy, redirects, POST ou pull."""
    req = urllib.request.Request(
        "http://127.0.0.1:11434/api/tags",
        headers={"Accept": "application/json"}, method="GET",
    )
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect(),
    )
    try:
        with opener.open(req, timeout=3) as response:
            if response.status != 200:
                return {"status": "UNAVAILABLE", "present": False, "digest": None}
            raw = response.read(MAX_MODEL_RESPONSE_BYTES + 1)
        if len(raw) > MAX_MODEL_RESPONSE_BYTES:
            return {"status": "INVALID_RESPONSE", "present": False, "digest": None}
        data = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, ValueError, urllib.error.URLError):
        return {"status": "UNAVAILABLE", "present": False, "digest": None}
    if not isinstance(data, dict) or not isinstance(data.get("models"), list):
        return {"status": "INVALID_RESPONSE", "present": False, "digest": None}
    for item in data["models"]:
        if not isinstance(item, dict):
            continue
        if item.get("name") == MODEL_NAME or item.get("model") == MODEL_NAME:
            digest = item.get("digest")
            if not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest.lower()):
                return {"status": "INVALID_DIGEST", "present": False, "digest": None}
            return {"status": "PRESENT", "present": True, "digest": digest.lower()}
    return {"status": "ABSENT", "present": False, "digest": None}




def decode_task_xml_strict(raw: bytes) -> str:
    """Decodifica Task Scheduler mantendo a declaracao XML sem reescrever bytes.

    Windows pode devolver UTF-16 com/sem BOM ou UTF-8 cuja declaracao XML
    ainda diga UTF-16. XML do runtime nunca e publicado no recibo.
    """
    if not raw or len(raw) > MAX_TASK_XML_BYTES:
        raise InventoryError("INSTALLED_TASK_XML_ENCODING_INVALID")
    try:
        if raw.startswith((bytes.fromhex("fffe"), bytes.fromhex("feff"))):
            return raw.decode("utf-16")
        if raw.startswith(bytes.fromhex("efbbbf")):
            return raw.decode("utf-8-sig")
        if raw[:2] == bytes.fromhex("3c00"):
            return raw.decode("utf-16-le")
        if raw[:2] == bytes.fromhex("003c"):
            return raw.decode("utf-16-be")
        return raw.decode("utf-8")
    except UnicodeError as exc:
        raise InventoryError("INSTALLED_TASK_XML_ENCODING_INVALID") from exc


def read_installed_release_receipt(metadata: dict[str, Any]) -> dict[str, Any]:
    """Le SHA-256 real e vinculo da acao agendada, sem alterar o Windows.

    Nao confunde metadata ou Task S4U existente com a versao em execucao.
    Falha fechado ao detectar redirect, divergencia de bytes ou acao inesperada.
    """
    sha = metadata.get("source_sha")
    if not isinstance(sha, str) or not SHA_RE.fullmatch(sha):
        raise InventoryError("INSTALLED_SHA_INVALID")
    runtime = watchdog.runtime_root()
    release = runtime / "releases" / sha / "scripts" / "noteri_control_plane_watchdog.py"
    launcher._guard_release_location(runtime, release)
    recorded = metadata.get("release_script")
    if (not isinstance(recorded, str) or not Path(recorded).is_absolute()
            or os.path.normcase(os.path.abspath(recorded)) !=
               os.path.normcase(os.path.abspath(release))):
        raise InventoryError("INSTALLED_RELEASE_PATH_INVALID")
    if not release.is_file() or release.stat().st_size > MAX_RELEASE_BYTES:
        raise InventoryError("INSTALLED_RELEASE_UNAVAILABLE")
    first = release.read_bytes()
    if not first or first != release.read_bytes():
        raise InventoryError("INSTALLED_RELEASE_CHANGED_DURING_READ")
    digest = hashlib.sha256(first).hexdigest()
    if metadata.get("release_sha256") != digest:
        raise InventoryError("INSTALLED_RELEASE_DIGEST_MISMATCH")
    runner_home = watchdog.validate_runner_home(Path(str(metadata.get("runner_home") or "")))
    query = subprocess.run(
        [str(watchdog.schtasks_path()), "/Query", "/TN", watchdog.TASK_NAME, "/XML"],
        capture_output=True, check=False, timeout=20,
    )
    if (query.returncode != 0 or not query.stdout
            or len(query.stdout) > MAX_TASK_XML_BYTES):
        raise InventoryError("INSTALLED_TASK_XML_UNAVAILABLE")
    from noteri_watchdog_transactional_upgrade import UpgradeBlocked, _task_contract
    try:
        _task_contract(decode_task_xml_strict(query.stdout),
                       release, runner_home)
    except UpgradeBlocked as exc:
        code = str(exc)
        # Reutilizar a classificacao fixa do contrato de Task Scheduler.
        safe = {"TASK_ACTION_UNEXPECTED", "TASK_ACTION_PATH_MISMATCH",
                "TASK_LOGON_NOT_S4U", "TASK_BOOT_TRIGGER_MISSING",
                "TASK_DISABLED", "TASK_XML_INVALID"}
        if code in safe:
            raise InventoryError("INSTALLED_" + code) from exc
        raise InventoryError("INSTALLED_TASK_ACTION_NOT_BOUND") from exc
    except (ValueError, UnicodeError) as exc:
        raise InventoryError("INSTALLED_TASK_ACTION_NOT_BOUND") from exc
    return {
        "installed_release_sha256": digest,
        "task_definition_sha256": hashlib.sha256(query.stdout).hexdigest(),
        "task_action_verified": True,
    }


def inventory(expected_sha: str, correlation_id: str, confirm: str) -> dict[str, Any]:
    if confirm != CONFIRM:
        raise InventoryError("CONFIRMATION_INVALID")
    if not SHA_RE.fullmatch(expected_sha):
        raise InventoryError("EXPECTED_SHA_INVALID")
    if not CORRELATION_RE.fullmatch(correlation_id):
        raise InventoryError("CORRELATION_ID_INVALID")
    require_identity(host=socket.gethostname(), platform=os.name)
    root = Path(__file__).resolve().parents[1]
    if checkout_sha(root) != expected_sha:
        raise InventoryError("SOURCE_SHA_MISMATCH")

    # Não chamar watchdog.cycle(), launcher.launch() ou instalador.
    profile = watchdog.runtime_profile()
    reasons: list[str] = []
    try:
        metadata = safe_metadata(watchdog.metadata_path())
    except InventoryError as exc:
        metadata = {}
        reasons.append(str(exc))
    source = root / "scripts" / "noteri_control_plane_watchdog.py"
    stored_sha = metadata.get("source_sha")
    if not isinstance(stored_sha, str) or not SHA_RE.fullmatch(stored_sha):
        stored_sha = None
    installed = False
    if metadata:
        try:
            launcher.attest_installed_release(metadata, expected_sha, source)
            installed = True
        except (launcher.LauncherError, OSError, ValueError, AttributeError, TypeError, KeyError) as exc:
            code = str(exc) if isinstance(exc, launcher.LauncherError) else ""
            reasons.append(code if code.startswith("WATCHDOG_INSTALLED_") else "WATCHDOG_ATTESTATION_FAILED")
    observed_release = {
        "installed_release_sha256": None,
        "task_definition_sha256": None,
        "task_action_verified": False,
    }
    if metadata:
        try:
            observed_release = read_installed_release_receipt(metadata)
        except InventoryError as exc:
            # Expor somente codigos permitidos, nunca paths/erro original.
            safe = {
                "INSTALLED_SHA_INVALID", "INSTALLED_RELEASE_PATH_INVALID",
                "INSTALLED_RELEASE_UNAVAILABLE",
                "INSTALLED_RELEASE_CHANGED_DURING_READ",
                "INSTALLED_RELEASE_DIGEST_MISMATCH",
                "INSTALLED_TASK_XML_UNAVAILABLE",
                "INSTALLED_TASK_XML_ENCODING_INVALID",
                "INSTALLED_TASK_ACTION_NOT_BOUND",
                "INSTALLED_TASK_ACTION_UNEXPECTED",
                "INSTALLED_TASK_ACTION_PATH_MISMATCH",
                "INSTALLED_TASK_LOGON_NOT_S4U",
                "INSTALLED_TASK_BOOT_TRIGGER_MISSING",
                "INSTALLED_TASK_DISABLED", "INSTALLED_TASK_XML_INVALID",
            }
            code = str(exc)
            reasons.append(code if code in safe else "INSTALLED_RELEASE_READBACK_BLOCKED")
        except launcher.LauncherError:
            reasons.append("INSTALLED_RELEASE_REDIRECTED")
        except watchdog.WatchdogError:
            reasons.append("INSTALLED_RUNNER_CONTRACT_INVALID")
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError,
                AttributeError, TypeError):
            reasons.append("INSTALLED_RELEASE_READBACK_BLOCKED")
    try:
        task = launcher.task_status()
        task_ready = isinstance(task, dict) and launcher.task_headless_ready(task)
    except (OSError, ValueError, AttributeError, TypeError, KeyError):
        task_ready = False
    if not task_ready:
        reasons.append("TASK_S4U_NOT_VERIFIED")
    if profile != "NORMAL":
        reasons.append("PROFILE_NOT_NORMAL")
    model = read_model_tags()
    if not model["present"]:
        reasons.append("QWEN7B_NOT_ATTESTED")
    return {
        "schema_version": 1,
        "result": "NOTERI_WATCHDOG_READONLY_INVENTORY",
        "correlation_id": correlation_id,
        "expected_sha": expected_sha,
        "installed_source_sha": stored_sha,
        **observed_release,
        "installed_attested": installed,
        "live_task_s4u": task_ready,
        "profile": profile,
        "model_name": MODEL_NAME,
        "model": model,
        "blocking_reasons": sorted(set(reasons)),
        "maintenance": maintenance_inventory(),
        "source_sha_verified": True,
        "installation_authorized": False,
        "ready_for_builder": False,
        "session_gateway_readback_required": True,
        "task_action_readback_required": True,
        "cost_zero_attestation_required": True,
        "production_touched": False,
        "state_changed": False,
        "inference_performed": False,
        "model_downloaded": False,
    }


def maintenance_inventory():
    """Read metadata only. Never import or invoke the privileged provider."""
    import ctypes
    data = {"admin": bool(ctypes.windll.shell32.IsUserAnAdmin()),
            "file": "unknown", "pin": "unknown", "matches": False}
    try:
        pin = watchdog._provider_pin()
        data["pin"] = "present"
    except FileNotFoundError:
        data["pin"] = "missing"
    except (OSError, watchdog.WatchdogError, TypeError):
        data["pin"] = "unverified"
    try:
        p = watchdog.PROVIDER_FILE
        if p.resolve(strict=True) != p or not p.is_file():
            data["file"] = "invalid"
        else:
            data["file"] = "present"
            if data["pin"] == "present":
                data["matches"] = hashlib.sha256(p.read_bytes()).hexdigest() == pin
    except FileNotFoundError:
        data["file"] = "missing"
    except OSError:
        data["file"] = "unverified"
    import winreg, base64
    found = []
    for name in ("GatewayPublicKey", "Reviewer954PublicKey"):
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, watchdog.PROVIDER_POLICY, 0,
                                winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
                raw,kind=winreg.QueryValueEx(key,name)
            public=base64.b64decode(raw,validate=True)
            if kind!=winreg.REG_SZ or len(public)!=32 or not any(public):
                raise ValueError()
            found.append(public)
            data[name]="configured"
        except FileNotFoundError:
            data[name]="missing"
        except (TypeError,ValueError,OSError):
            data[name]="unverified"
    data["distinct_keys"]=len(set(found))==2
    return data


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--expected-sha", required=True)
    parser.add_argument("--correlation-id", required=True)
    parser.add_argument("--confirm", required=True)
    args = parser.parse_args()
    try:
        receipt = inventory(args.expected_sha, args.correlation_id, args.confirm)
    except (InventoryError, OSError, subprocess.SubprocessError) as exc:
        code = str(exc) if isinstance(exc, InventoryError) else "INVENTORY_UNAVAILABLE"
        receipt = {
            "schema_version": 1, "result": "NOTERI_WATCHDOG_INVENTORY_BLOCKED",
            "reason": code, "state_changed": False, "production_touched": False,
            "ready_for_builder": False,
        }
        print(json.dumps(receipt, sort_keys=True))
        return 2
    print(json.dumps(receipt, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
