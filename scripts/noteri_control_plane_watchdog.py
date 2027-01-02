#!/usr/bin/env python3
"""Watchdog local do runner GitHub Actions no Noteri, independente de RDC."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

try:
    import winreg
except ModuleNotFoundError:  # pragma: no cover - disponível apenas no Windows
    winreg = None
from pathlib import Path
from typing import Any

EXPECTED_HOST = "Noteri"
TASK_FOLDER = r"\Automation"
TASK_LEAF_NAME = "ReqSysNoteriControlPlaneWatchdog"
TASK_NAME = rf"{TASK_FOLDER}\{TASK_LEAF_NAME}"
SERVICE_NAME = "reqsys-noteri-control-plane-watchdog"
INSTALL_CONFIRM = "INSTALL-NOTERI-CONTROL-PLANE-WATCHDOG"
SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
TASK_TRIGGER_BOOT = 8
TASK_ACTION_EXEC = 0
TASK_LOGON_S4U = 2
TASK_CREATE_OR_UPDATE = 6
TASK_RUNLEVEL_LUA = 0
TASK_INSTANCES_IGNORE_NEW = 2
DEFAULT_INTERVAL_SECONDS = 15
RUN_KEY = r"Software\\Microsoft\\Windows\\CurrentVersion\\Run"
RUN_VALUE = "ReqSysNoteriControlPlaneWatchdog"


class WatchdogError(RuntimeError):
    pass


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def runtime_root() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    if not base:
        raise WatchdogError("LOCALAPPDATA não definido")
    return Path(base) / "ReqSys" / "NoteriControlPlaneWatchdog"


def state_path() -> Path:
    return runtime_root() / "state.json"


def metadata_path() -> Path:
    return runtime_root() / "metadata.json"


def require_noteri() -> str:
    if os.name != "nt":
        raise WatchdogError("Windows obrigatório")
    host = socket.gethostname()
    if host.casefold() != EXPECTED_HOST.casefold():
        raise WatchdogError(f"host não autorizado: {host}")
    return host


def validate_source_sha(value: str) -> str:
    value = value.strip()
    if not SHA_RE.fullmatch(value):
        raise WatchdogError("source_sha deve ser SHA completo")
    return value.lower()


def validate_runner_home(path: Path) -> Path:
    root = path.resolve()
    required = [root / ".runner", root / "run.cmd", root / "bin" / "Runner.Listener.exe"]
    if not all(item.is_file() for item in required):
        raise WatchdogError("runner_home não atende contrato local")
    return root


def tasklist_path() -> Path:
    target = Path(os.environ.get("SystemRoot") or r"C:\Windows") / "System32" / "tasklist.exe"
    if not target.is_file():
        raise WatchdogError("tasklist.exe não encontrado")
    return target


def runner_running() -> bool:
    result = subprocess.run(
        [str(tasklist_path()), "/FI", "IMAGENAME eq Runner.Listener.exe", "/FO", "CSV", "/NH"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
    )
    if result.returncode != 0:
        raise WatchdogError("runner_probe_failed")
    return "runner.listener.exe" in result.stdout.casefold()


def start_runner(runner_home: Path, timeout_seconds: float = 15.0) -> bool:
    # Releitura imediatamente antes do processo: transições para ESTUDO são bloqueantes.
    if runtime_profile() != "NORMAL":
        return False
    root = validate_runner_home(runner_home)
    comspec = Path(os.environ.get("ComSpec") or r"C:\Windows\System32\cmd.exe")
    if not comspec.is_file():
        raise WatchdogError("cmd.exe não encontrado")
    subprocess.Popen(
        [str(comspec), "/d", "/c", str(root / "run.cmd")],
        cwd=str(root),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW,
        close_fds=True,
    )
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        if runner_running():
            return True
        time.sleep(0.5)
    return runner_running()


def atomic_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


def runtime_profile() -> str:
    """Consulta o perfil persistido; perfil ausente/inconsistente bloqueia o runner."""
    path = runtime_root().parent / "TodoGlobal24x7" / "host-profile.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeError):
        return "UNVERIFIED"
    if not isinstance(payload, dict):
        return "UNVERIFIED"
    if str(payload.get("host") or "").casefold() != EXPECTED_HOST.casefold():
        return "UNVERIFIED"
    profile = payload.get("profile")
    accepts_development = payload.get("accepts_new_development")
    if profile == "NORMAL" and accepts_development is True:
        return "NORMAL"
    if profile == "ESTUDO" and accepts_development is False:
        return "ESTUDO"
    return "UNVERIFIED"


# 01 Parâmetros. O provedor protegido entrega a sessão e a aprovação vigente.
REPO1705 = "ericson-j-santos/desktop-pc24x7-runtime"
RUN1705 = 53042268835
HEAD1705 = "431e8962452c90977b4ee65fc8ddb7351467d097"
NAMES1705 = {"Linux":"Portable Linux compile and tests","Windows":"Python compile and tests"}
INTERVAL1705 = 300
_next1705 = 0.0

# 02 Processamento. Sem shell, credenciais, registro direto ou reexecução.
# 01 Parâmetros do provedor instalado pela administração local.
PROVIDER_FILE = Path(r"C:\Program Files\PC24x7\pc24x7_session.py")
PROVIDER_POLICY = r"SOFTWARE\PC24x7\Maintenance"
PROVIDER_API = 1

# 02 Processamento. Não procurar módulos no checkout ou no perfil do usuário.
def _provider_pin():
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PROVIDER_POLICY, 0,
                         winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        digest, kind = winreg.QueryValueEx(key, "ProviderSHA256")
        if kind != winreg.REG_SZ or not re.fullmatch("[0-9a-f]{64}", digest):
            raise WatchdogError("provider_pin_invalid")
        return digest


def protected_provider():
    import types
    require_noteri()
    try:
        pin = _provider_pin()
        if PROVIDER_FILE.resolve(strict=True) != PROVIDER_FILE:
            raise WatchdogError("provider_redirect")
        source = PROVIDER_FILE.read_bytes()
    except FileNotFoundError:
        return None
    if hashlib.sha256(source).hexdigest() != pin:
        raise WatchdogError("provider_digest_invalid")
    # Usar os mesmos bytes conferidos, sem cache .pyc ou importação por nome.
    module = types.ModuleType("pc24x7_session")
    module.__file__ = str(PROVIDER_FILE)
    exec(compile(source, module.__file__, "exec"), module.__dict__)
    if (getattr(module, "MAINTENANCE_API", None) != PROVIDER_API or
        not all(callable(getattr(module, n, None)) for n in
                ("exclusive_snapshot", "authorized_upgrade"))):
        raise WatchdogError("provider_incompatible")
    return module


def maintain1705(provider):
    global _next1705
    if runtime_profile() != "NORMAL" or require_noteri().upper() != "NOTERI":
        return "paused"
    now = time.monotonic()
    if now < _next1705:
        return "deferred"
    _next1705 = now + INTERVAL1705
    if provider is protected_provider:
        provider = protected_provider()
    if provider is None:
        return "provider_missing"
    with provider.exclusive_snapshot(REPO1705, RUN1705, timeout=5) as session:
        r, jobs, approval = session.run, session.jobs, session.approval
        attempt = r["run_attempt"]
        if (session.repository != REPO1705 or r["id"] != RUN1705 or
            r["path"] != ".github/workflows/ci.yml" or r["head_sha"] != HEAD1705 or
            type(attempt) is not int or attempt < 2 or r["status"] not in ("queued","in_progress")
            or r.get("conclusion") is not None or len(jobs)!=2 or session.verified is not True):
            return "inactive"
        pair = {}
        for osname,name in NAMES1705.items():
            matches = [j for j in jobs if j["name"]==name]
            if len(matches)!=1:
                return "ambiguous"
            j = matches[0]
            if (j["run_attempt"]!=attempt or j["run_id"]!=RUN1705 or j["head_sha"]!=HEAD1705
                or type(j["id"]) is not int or j["id"]<=0 or
                sorted(j["labels"])!=sorted(["self-hosted",osname,"isolated-ci"])):
                return "invalid_job"
            pair[osname]=j
        ids = {s:j["id"] for s,j in pair.items()}
        if (len(set(ids.values()))!=2 or approval != dict(attempt=attempt,jobs=ids)
            or not time.time() < session.expires <= time.time()+300):
            return "approval_required"
        result = {}
        for s,j in pair.items():
            result[s]="skip"
            if j["status"]!="queued" or j.get("conclusion") is not None:
                continue
            try:
                x=session.inspect(s)
                if (any(x[k] is not True for k in ("verified","complete","isolated","exactJobAdmission"))
                    or x["pending"] is not False or x["hosted"] is not False or x["cost"]!=0):
                    result[s]="blocked"
                    continue
                if x["count"]==1 and x["localCount"]==1 and x["sameIdentity"] is True:
                    result[s]="existing" if x["online"] else "offline_requires_review"
                    continue
                if x["count"]!=0 or x["localCount"]!=0:
                    result[s]="conflict"
                    continue
                if runtime_profile()!="NORMAL" or time.time()>=session.expires:
                    result[s]="expired"
                    continue
                # Provedor deve reler fila e reserva persistente antes de emitir.
                session.request_once(operation="REGISTER_ISOLATED_1705",repository=REPO1705,
                    run_id=RUN1705,head_sha=HEAD1705,attempt=attempt,job_id=j["id"],
                    system=s,replace=False,restart=False,registration_only=True)
                result[s]="await_independent_readback"
            except Exception:
                result[s]="blocked"
        return result


def cycle(runner_home: Path) -> dict[str, Any]:
    host = require_noteri()
    profile = runtime_profile()
    if profile != "NORMAL":
        # ESTUDO não deve sondar nem iniciar executores. Perfil inválido falha fechado.
        payload = {
            "ok": profile == "ESTUDO",
            "status": "paused_study_mode" if profile == "ESTUDO" else "blocked_profile_unverified",
            "service": SERVICE_NAME,
            "host": host,
            "profile": profile,
            "runner_running_before": None,
            "runner_start_attempted": False,
            "runner_started": False,
            "runner_running_after": None,
            "rdc_required": False,
            "production_touched": False,
            "secrets_read": False,
            "reboot_performed": False,
            "observed_at": now_iso(),
        }
        atomic_json(state_path(), payload)
        return payload
    root = validate_runner_home(runner_home)
    before = runner_running()
    started = False
    if not before:
        started = start_runner(root)
    after = runner_running()
    payload = {
        "ok": bool(after),
        "service": SERVICE_NAME,
        "host": host,
        "profile": profile,
        "runner_home": str(root),
        "runner_running_before": before,
        "runner_start_attempted": not before,
        "runner_started": started,
        "runner_running_after": after,
        "rdc_required": False,
        "production_touched": False,
        "secrets_read": False,
        "reboot_performed": False,
        "observed_at": now_iso(),
    }
    try:
        payload["maintenance1705"] = maintain1705(protected_provider)
    except Exception:
        payload["maintenance1705"] = "blocked"
    atomic_json(state_path(), payload)
    return payload


def _scheduler():
    try:
        import win32com.client  # type: ignore
    except ImportError as exc:
        raise WatchdogError("pywin32 indisponível") from exc
    service = win32com.client.Dispatch("Schedule.Service")
    service.Connect()
    return service


def ensure_task_folder(service):
    root = service.GetFolder("\\")
    try:
        return service.GetFolder(TASK_FOLDER)
    except Exception:
        return root.CreateFolder(TASK_FOLDER.lstrip("\\"))


def whoami_path() -> Path:
    target = Path(os.environ.get("SystemRoot") or r"C:\Windows") / "System32" / "whoami.exe"
    if not target.is_file():
        raise WatchdogError("whoami.exe não encontrado")
    return target


def current_principal_candidates() -> list[tuple[str, str]]:
    completed = subprocess.run(
        [str(whoami_path()), "/user", "/fo", "csv", "/nh"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=20,
        check=False,
    )
    candidates: list[tuple[str, str]] = []
    if completed.returncode == 0 and completed.stdout.strip():
        try:
            row = next(csv.reader([completed.stdout.strip()]))
        except (csv.Error, StopIteration):
            row = []
        if len(row) >= 2:
            account = row[0].strip()
            sid = row[1].strip()
            if sid:
                candidates.append(("sid", sid))
            if account:
                candidates.append(("whoami", account))

    if not candidates:
        fallback = subprocess.run(
            [str(whoami_path())],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=20,
            check=False,
        )
        account = fallback.stdout.strip() if fallback.returncode == 0 else ""
        if account:
            candidates.append(("whoami", account))

    unique: list[tuple[str, str]] = []
    seen: set[str] = set()
    for source, value in candidates:
        key = value.casefold()
        if key and key not in seen:
            seen.add(key)
            unique.append((source, value))
    if not unique:
        raise WatchdogError("identidade Windows atual indisponível")
    return unique


def _task_definition(
    service,
    *,
    python_executable: str,
    release_script: Path,
    runner_home: Path,
    principal_id: str,
):
    definition = service.NewTask(0)
    definition.RegistrationInfo.Description = "ReqSys Noteri control-plane watchdog"
    definition.Settings.Enabled = True
    definition.Settings.StartWhenAvailable = True
    definition.Settings.MultipleInstances = TASK_INSTANCES_IGNORE_NEW
    definition.Settings.RestartCount = 5
    definition.Settings.RestartInterval = "PT1M"
    trigger = definition.Triggers.Create(TASK_TRIGGER_BOOT)
    trigger.Enabled = True
    action = definition.Actions.Create(TASK_ACTION_EXEC)
    action.Path = python_executable
    action.Arguments = subprocess.list2cmdline(
        [str(release_script), "watch", "--runner-home", str(runner_home)]
    )
    action.WorkingDirectory = str(release_script.parent)
    principal = definition.Principal
    principal.LogonType = TASK_LOGON_S4U
    principal.RunLevel = TASK_RUNLEVEL_LUA
    principal.UserId = principal_id
    return definition


def schtasks_path() -> Path:
    target = Path(os.environ.get("SystemRoot") or r"C:\Windows") / "System32" / "schtasks.exe"
    if not target.is_file():
        raise WatchdogError("schtasks.exe não encontrado")
    return target


def _decode_task_xml(raw: bytes) -> str:
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16")
    return raw.decode("utf-8", errors="replace")


def task_contract() -> dict[str, Any]:
    completed = subprocess.run(
        [str(schtasks_path()), "/Query", "/TN", TASK_NAME, "/XML"],
        capture_output=True,
        timeout=30,
        check=False,
    )
    if completed.returncode != 0:
        return {
            "exists": False,
            "enabled": False,
            "trigger_at_startup": False,
            "logon_type": "",
            "validator": "schtasks_xml",
        }
    try:
        root = ET.fromstring(_decode_task_xml(completed.stdout))
    except (ET.ParseError, UnicodeError) as exc:
        return {
            "exists": True,
            "enabled": False,
            "trigger_at_startup": False,
            "logon_type": "",
            "validator": "schtasks_xml",
            "parse_error": type(exc).__name__,
        }
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    enabled_text = (
        root.findtext("./t:Settings/t:Enabled", default="true", namespaces=ns) or "true"
    ).strip()
    logon_type = (
        root.findtext("./t:Principals/t:Principal/t:LogonType", default="", namespaces=ns) or ""
    ).strip()
    boot = root.find("./t:Triggers/t:BootTrigger", ns) is not None
    return {
        "exists": True,
        "enabled": enabled_text.casefold() == "true",
        "trigger_at_startup": boot,
        "logon_type": logon_type,
        "validator": "schtasks_xml",
    }


def task_contract_ready(task: dict[str, Any]) -> bool:
    return (
        task.get("exists") is True
        and task.get("enabled") is True
        and task.get("trigger_at_startup") is True
        and str(task.get("logon_type") or "").casefold() == "s4u"
    )


def _delete_task_best_effort() -> None:
    try:
        subprocess.run(
            [str(schtasks_path()), "/Delete", "/TN", TASK_NAME, "/F"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=20,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        pass


def _exception_hresults(exc: BaseException) -> list[int]:
    result: list[int] = []
    direct = getattr(exc, "hresult", None)
    if isinstance(direct, int):
        result.append(direct)
    args = getattr(exc, "args", ())
    if len(args) >= 3 and isinstance(args[2], tuple) and len(args[2]) >= 6:
        nested = args[2][5]
        if isinstance(nested, int):
            result.append(nested)
    unique: list[int] = []
    for value in result:
        if value not in unique:
            unique.append(value)
    return unique


def _hresult_label(value: int) -> str:
    return f"0x{value & 0xFFFFFFFF:08X}"


def _failure_label(source: str, mode: str, exc: BaseException) -> str:
    codes = _exception_hresults(exc)
    suffix = ",".join(_hresult_label(code) for code in codes) if codes else type(exc).__name__
    return f"{source}/{mode}:{suffix}"


def _validate_registered_task(registration_method: str, principal_source: str) -> dict[str, Any]:
    task = task_contract()
    if not task_contract_ready(task):
        _delete_task_best_effort()
        raise WatchdogError(f"task_contract_mismatch:{registration_method}")
    return {
        "exists": True,
        "trigger": "AtStartup",
        "logon": "S4U",
        "run_level": "limited",
        "principal_source": principal_source,
        "registration_method": registration_method,
        "contract": task,
    }


def _register_com_s4u(
    folder,
    service,
    *,
    python_executable: str,
    release_script: Path,
    runner_home: Path,
    candidates: list[tuple[str, str]],
) -> tuple[dict[str, Any] | None, list[str]]:
    failures: list[str] = []
    for source, principal_id in candidates:
        for mode in ("explicit_null_password", "definition_principal"):
            definition = _task_definition(
                service,
                python_executable=python_executable,
                release_script=release_script,
                runner_home=runner_home,
                principal_id=principal_id,
            )
            try:
                if mode == "explicit_null_password":
                    folder.RegisterTaskDefinition(
                        TASK_LEAF_NAME,
                        definition,
                        TASK_CREATE_OR_UPDATE,
                        principal_id,
                        None,
                        TASK_LOGON_S4U,
                    )
                else:
                    folder.RegisterTaskDefinition(
                        TASK_LEAF_NAME,
                        definition,
                        TASK_CREATE_OR_UPDATE,
                        None,
                        None,
                        TASK_LOGON_S4U,
                    )
                return _validate_registered_task(f"com_{mode}", source), failures
            except Exception as exc:
                failures.append(_failure_label(source, mode, exc))
    return None, failures


def _schtasks_account_candidates(candidates: list[tuple[str, str]]) -> list[tuple[str, str | None]]:
    result: list[tuple[str, str | None]] = [("current_user", None)]
    seen: set[str] = set()
    host = socket.gethostname().strip()
    for source, value in candidates:
        if source == "sid":
            continue
        value = value.strip()
        if not value:
            continue
        options = [(source, value)]
        if "\\" in value:
            prefix, username = value.split("\\", 1)
            if username and prefix.casefold() == host.casefold():
                options.extend(
                    [
                        ("local_dot", f".\\{username}"),
                        ("local_name", username),
                    ]
                )
        for option_source, option_value in options:
            key = option_value.casefold()
            if key not in seen:
                seen.add(key)
                result.append((option_source, option_value))
    return result


def _register_schtasks_np(
    *,
    python_executable: str,
    release_script: Path,
    runner_home: Path,
    candidates: list[tuple[str, str]],
) -> tuple[dict[str, Any] | None, list[str]]:
    command = subprocess.list2cmdline(
        [
            python_executable,
            str(release_script),
            "watch",
            "--runner-home",
            str(runner_home),
        ]
    )
    failures: list[str] = []
    for source, account in _schtasks_account_candidates(candidates):
        argv = [
            str(schtasks_path()),
            "/Create",
            "/TN",
            TASK_NAME,
            "/TR",
            command,
            "/SC",
            "ONSTART",
            "/RL",
            "LIMITED",
            "/NP",
            "/F",
            "/HRESULT",
        ]
        if account is not None:
            argv.extend(["/RU", account])
        completed = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
            check=False,
        )
        if completed.returncode != 0:
            failures.append(f"{source}/schtasks_np:exit={completed.returncode}")
            continue
        try:
            return _validate_registered_task("schtasks_np", source), failures
        except WatchdogError:
            failures.append(f"{source}/schtasks_np:task_contract_mismatch")
    return None, failures


def register_task(*, python_executable: str, release_script: Path, runner_home: Path) -> dict[str, Any]:
    service = _scheduler()
    folder = ensure_task_folder(service)
    candidates = current_principal_candidates()

    task, com_failures = _register_com_s4u(
        folder,
        service,
        python_executable=python_executable,
        release_script=release_script,
        runner_home=runner_home,
        candidates=candidates,
    )
    if task is not None:
        return task

    task, native_failures = _register_schtasks_np(
        python_executable=python_executable,
        release_script=release_script,
        runner_home=runner_home,
        candidates=candidates,
    )
    if task is not None:
        return task

    failures = com_failures + native_failures
    raise WatchdogError("falha ao registrar S4U sem senha: " + ",".join(failures))

def install_logon_fallback(*, python_executable: str, release_script: Path, runner_home: Path) -> dict[str, Any]:
    if winreg is None:
        raise WatchdogError("winreg indisponível fora do Windows")
    command = subprocess.list2cmdline(
        [
            python_executable,
            str(release_script),
            "watch",
            "--runner-home",
            str(runner_home),
        ]
    )
    with winreg.CreateKeyEx(
        winreg.HKEY_CURRENT_USER,
        RUN_KEY,
        0,
        winreg.KEY_SET_VALUE,
    ) as key:
        winreg.SetValueEx(key, RUN_VALUE, 0, winreg.REG_SZ, command)
    return {
        "exists": True,
        "trigger": "AtLogon",
        "scope": "HKCU",
        "value_name": RUN_VALUE,
        "headless": False,
    }


def install(repo_root: Path, runner_home: Path, source_sha: str, confirm: str) -> dict[str, Any]:
    if confirm != INSTALL_CONFIRM:
        raise WatchdogError("confirmação inválida")
    host = require_noteri()
    sha = validate_source_sha(source_sha)
    runner = validate_runner_home(runner_home)
    source = repo_root.resolve() / "scripts" / "noteri_control_plane_watchdog.py"
    if not source.is_file():
        raise WatchdogError("script fonte ausente")
    release_dir = runtime_root() / "releases" / sha / "scripts"
    release_dir.mkdir(parents=True, exist_ok=True)
    release_script = release_dir / source.name
    shutil.copy2(source, release_script)
    digest = hashlib.sha256(release_script.read_bytes()).hexdigest()
    activation_pending = False
    task: dict[str, Any]
    logon_fallback: dict[str, Any] | None = None
    try:
        task = register_task(
            python_executable=sys.executable,
            release_script=release_script,
            runner_home=runner,
        )
    except Exception as exc:
        text = repr(exc).casefold()
        if "-2147024891" in text or "access is denied" in text or "acesso negado" in text:
            activation_pending = True
            task = {"exists": False, "error": "access_denied"}
            logon_fallback = install_logon_fallback(
                python_executable=sys.executable,
                release_script=release_script,
                runner_home=runner,
            )
        else:
            raise
    metadata = {
        "schema_version": "1",
        "service": SERVICE_NAME,
        "host": host,
        "source_sha": sha,
        "release_script": str(release_script),
        "release_sha256": digest,
        "runner_home": str(runner),
        "task": task,
        "logon_fallback": logon_fallback,
        "runtime_persistent_after_login": bool(logon_fallback) or not activation_pending,
        "headless_persistence": not activation_pending,
        "activation_pending": activation_pending,
        "requires_uac_activation": activation_pending,
        "rdc_required": False,
        "production_touched": False,
        "secrets_read": False,
        "installed_at": now_iso(),
    }
    atomic_json(metadata_path(), metadata)
    current = cycle(runner)
    return {
        "ok": current["ok"] and not activation_pending,
        "runtime_ok": current["ok"],
        "activation_pending": activation_pending,
        "requires_uac_activation": activation_pending,
        "task": task,
        "logon_fallback": logon_fallback,
        "runtime_persistent_after_login": bool(logon_fallback) or not activation_pending,
        "headless_persistence": not activation_pending,
        "state": current,
        "metadata": metadata,
    }


def guarded_cycle(runner_home: Path, max_attempts: int = 3) -> dict[str, Any]:
    """Bound retries to transient IO errors. Never infer a missing runner from a timeout."""
    for attempt in range(1, max_attempts + 1):
        try:
            return cycle(runner_home)
        except Exception as exc:
            code = getattr(exc, "winerror", None)
            transient = isinstance(exc, subprocess.TimeoutExpired) or (
                isinstance(exc, OSError) and code in (32, 33, 121, 170)
            )
            try:
                atomic_json(runtime_root() / "last_failure.json", {
                    "observed_at": now_iso(), "type": type(exc).__name__,
                    "winerror": code, "attempt": attempt, "transient": transient,
                })
            except OSError:
                pass
            if not transient or attempt >= max_attempts:
                raise
            time.sleep(2 ** (attempt - 1))
    raise ValueError("max_attempts")


def watch(runner_home: Path, interval_seconds: int) -> int:
    require_noteri()
    validate_runner_home(runner_home)
    interval = max(5, min(interval_seconds, 300))
    retry_delay = interval
    while True:
        result = guarded_cycle(runner_home)
        if result.get("profile") == "NORMAL" and not result.get("ok"):
            retry_delay = min(300, max(interval, retry_delay * 2))
        else:
            retry_delay = interval
        time.sleep(retry_delay)


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)
    install_parser = sub.add_parser("install")
    install_parser.add_argument("--repo-root", type=Path, required=True)
    install_parser.add_argument("--runner-home", type=Path, required=True)
    install_parser.add_argument("--source-sha", required=True)
    install_parser.add_argument("--confirm", required=True)
    install_parser.add_argument("--result-path", type=Path)
    cycle_parser = sub.add_parser("cycle")
    cycle_parser.add_argument("--runner-home", type=Path, required=True)
    watch_parser = sub.add_parser("watch")
    watch_parser.add_argument("--runner-home", type=Path, required=True)
    watch_parser.add_argument("--interval-seconds", type=int, default=DEFAULT_INTERVAL_SECONDS)
    args = parser.parse_args()
    try:
        if args.command == "install":
            payload = install(args.repo_root, args.runner_home, args.source_sha, args.confirm)
            if args.result_path:
                atomic_json(args.result_path.resolve(), payload)
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
            return 0 if payload.get("ok") else 3
        if args.command == "cycle":
            payload = cycle(args.runner_home)
            print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
            return 0 if payload.get("ok") else 2
        return watch(args.runner_home, args.interval_seconds)
    except Exception as exc:
        payload = {
            "ok": False,
            "error": str(exc)[:1000],
            "error_type": type(exc).__name__,
            "rdc_required": False,
            "production_touched": False,
            "reboot_performed": False,
        }
        if getattr(args, "command", None) == "install" and getattr(args, "result_path", None):
            try:
                atomic_json(args.result_path.resolve(), payload)
            except Exception:
                pass
        print(json.dumps(payload, ensure_ascii=False, sort_keys=True))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
