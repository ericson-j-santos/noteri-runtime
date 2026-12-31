#!/usr/bin/env python3
"""Upgrade transacional do watchdog do Noteri (somente por Gateway autorizado).

Nao e um bootstrap nem um atalho de permissao: a API de mutacao exige caller
admin ja autorizado, SHA fixado, backup íntegro e readback independente.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import subprocess
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

SHA = re.compile(r"[0-9a-f]{40}\Z")
DIGEST = re.compile(r"[0-9a-f]{64}\Z")
ID = re.compile(r"[a-zA-Z0-9_-]{8,80}\Z")
CONFIRM = "UPGRADE-NOTERI-WATCHDOG-TRANSACTIONAL"
REPOSITORY = "ericson-j-santos/noteri-runtime"


class UpgradeBlocked(RuntimeError):
    pass


@dataclass(frozen=True)
class Request:
    old_sha: str
    old_digest: str
    target_sha: str
    target_digest: str
    correlation_id: str

    def validate(self) -> None:
        if not SHA.fullmatch(self.old_sha) or not SHA.fullmatch(self.target_sha):
            raise UpgradeBlocked("SHA_INVALID")
        if not DIGEST.fullmatch(self.old_digest) or not DIGEST.fullmatch(self.target_digest):
            raise UpgradeBlocked("DIGEST_INVALID")
        if not ID.fullmatch(self.correlation_id):
            raise UpgradeBlocked("CORRELATION_INVALID")
        if self.old_sha == self.target_sha:
            raise UpgradeBlocked("SAME_VERSION_USE_IDEMPOTENT_READBACK")


@dataclass(frozen=True)
class Snapshot:
    source_sha: str
    release_digest: str
    metadata: bytes
    task_xml: bytes
    installed_release: bytes


class Adapter(Protocol):
    def inspect(self) -> Snapshot: ...
    def verify_source(self, req: Request) -> None: ...
    def install(self, req: Request) -> None: ...
    def restore(self, saved: Snapshot) -> None: ...


def _hash(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _write_exclusive(path: Path, value: bytes) -> None:
    with path.open("xb") as f:
        f.write(value)
        f.flush()
        os.fsync(f.fileno())
    if path.read_bytes() != value:
        raise UpgradeBlocked("BACKUP_READBACK_MISMATCH")


def _backup(root: Path, req: Request, state: Snapshot) -> Path:
    # O root nao vem do usuario: WindowsAdapter define o runtime root canônico.
    if root.is_symlink() or root.joinpath("backups").is_symlink():
        raise UpgradeBlocked("BACKUP_ROOT_REDIRECTED")
    backups = root / "backups"
    backups.mkdir(parents=True, exist_ok=True)
    directory = backups / f"upgrade-{req.correlation_id}"
    directory.mkdir(mode=0o700, exist_ok=False)
    files = {"task.xml": state.task_xml, "metadata.json": state.metadata,
             "old-release.py": state.installed_release}
    for name, value in files.items():
        _write_exclusive(directory / name, value)
    manifest = {"schema_version": 1, "old_sha": req.old_sha,
                "target_sha": req.target_sha,
                "hashes": {name: _hash(value) for name, value in files.items()}}
    _write_exclusive(directory / "manifest.json", (json.dumps(manifest, sort_keys=True) + "\n").encode())
    for name, digest in manifest["hashes"].items():
        if _hash((directory / name).read_bytes()) != digest:
            raise UpgradeBlocked("BACKUP_DIGEST_MISMATCH")
    return directory


def _transact_core(adapter: Adapter, req: Request, backup_root: Path, *,
             authorized: bool = False, confirm: str = "") -> dict[str, object]:
    """Realiza upgrade somente se todas as precondicoes forem comprovadas.

    `authorized=False` e um preflight realmente sem mutacao (sem backup).
    `authorized=True` ainda precisa da confirmacao exata e do controle externo
    de sessao, Gateway, permissao, lock e autorizacao humana.
    """
    req.validate()
    adapter.verify_source(req)
    before = adapter.inspect()
    if before.source_sha == req.target_sha:
        if before.release_digest != req.target_digest:
            raise UpgradeBlocked("TARGET_DIGEST_MISMATCH")
        return {"result": "ALREADY_CURRENT", "state_changed": False, "target_sha": req.target_sha}
    if before.source_sha != req.old_sha or before.release_digest != req.old_digest:
        raise UpgradeBlocked("PREVIOUS_VERSION_MISMATCH")
    if _hash(before.installed_release) != req.old_digest:
        raise UpgradeBlocked("PREVIOUS_BYTES_MISMATCH")
    if not authorized:
        return {"result": "PREFLIGHT_OK_NOT_AUTHORIZED", "state_changed": False,
                "target_sha": req.target_sha, "old_sha": req.old_sha}
    if confirm != CONFIRM:
        raise UpgradeBlocked("EXPLICIT_CONFIRMATION_REQUIRED")
    directory = _backup(backup_root, req, before)
    try:
        if isinstance(adapter, WindowsAdapter):
            adapter.baseline = before
        adapter.install(req)
        after = adapter.inspect()  # leitura da tarefa e dos bytes reais, nao do exit-code
        if after.source_sha != req.target_sha or after.release_digest != req.target_digest:
            raise UpgradeBlocked("POST_INSTALL_ATTESTATION_MISMATCH")
        if _hash(after.installed_release) != req.target_digest:
            raise UpgradeBlocked("POST_INSTALL_BYTES_MISMATCH")
    except Exception as exc:
        try:
            adapter.restore(before)
            restored = adapter.inspect()
            if (restored.source_sha != before.source_sha or
                    restored.release_digest != before.release_digest or
                    restored.metadata != before.metadata or
                    _hash(restored.installed_release) != req.old_digest):
                raise UpgradeBlocked("ROLLBACK_READBACK_MISMATCH")
        except Exception as rollback_exc:
            raise UpgradeBlocked("ROLLBACK_FAILED_MANUAL_RECOVERY_REQUIRED;BACKUP_PRESERVED") from rollback_exc
        raise UpgradeBlocked("UPGRADE_FAILED_ROLLED_BACK;BACKUP_PRESERVED") from exc
    return {"result": "UPGRADE_VERIFIED", "state_changed": True,
            "target_sha": req.target_sha, "backup_manifest_sha256": _hash((directory / "manifest.json").read_bytes())}


@contextmanager
def _exclusive_upgrade_lease(root: Path):
    """Um unico escritor: queda inesperada preserva lock e bloqueia replay."""
    if root.is_symlink():
        raise UpgradeBlocked("LOCK_ROOT_REDIRECTED")
    lock = root / "upgrade.lock"
    fd = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write("LOCKED_UPGRADE_REQUIRES_GOVERNED_SESSION\n")
            stream.flush()
            os.fsync(stream.fileno())
    except Exception:
        # O lock permanece caso a escrita falhe, exige inspeção manual.
        raise
    try:
        yield
    except UpgradeBlocked as exc:
        if str(exc).startswith("ROLLBACK_FAILED_"):
            # Nao liberar a posse se a reversao deixou estado desconhecido.
            raise
        lock.unlink()
        raise
    except Exception:
        lock.unlink()
        raise
    else:
        lock.unlink()


def transact(adapter: Adapter, req: Request, backup_root: Path, *,
             authorized: bool = False, confirm: str = "") -> dict[str, object]:
    if not authorized:
        return _transact_core(adapter, req, backup_root, authorized=False, confirm=confirm)
    with _exclusive_upgrade_lease(backup_root):
        return _transact_core(adapter, req, backup_root, authorized=True, confirm=confirm)


def _task_contract(xml: bytes, release: Path, runner: Path) -> None:
    # Validar o Task Scheduler como fonte separada do metadata, antes da troca.
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    try:
        root = ET.fromstring(xml.decode("utf-8"))
    except ET.ParseError as exc:
        raise UpgradeBlocked("TASK_XML_INVALID") from exc
    action = root.findall("./t:Actions/t:Exec", ns)
    if len(action) != 1 or len(root.findall("./t:Actions/*", ns)) != 1:
        raise UpgradeBlocked("TASK_ACTION_UNEXPECTED")
    args = action[0].findtext("t:Arguments", default="", namespaces=ns)
    expected = subprocess.list2cmdline([str(release), "watch", "--runner-home", str(runner)])
    if args.casefold() != expected.casefold():
        raise UpgradeBlocked("TASK_ACTION_PATH_MISMATCH")
    if (root.findtext("./t:Principals/t:Principal/t:LogonType", namespaces=ns) or "").lower() != "s4u":
        raise UpgradeBlocked("TASK_LOGON_NOT_S4U")
    if root.find("./t:Triggers/t:BootTrigger", ns) is None:
        raise UpgradeBlocked("TASK_BOOT_TRIGGER_MISSING")
    if (root.findtext("./t:Settings/t:Enabled", default="true", namespaces=ns) or "true").lower() != "true":
        raise UpgradeBlocked("TASK_DISABLED")


def updated_task_xml(saved, previous, target, runner):
    """Preserve the registered definition, changing only the two release paths."""
    _task_contract(saved, previous, runner)
    ns = "http://schemas.microsoft.com/windows/2004/02/mit/task"
    root = ET.fromstring(saved.decode("utf-8"))
    action = root.find("./{*}Actions/{*}Exec")
    args = action.findall("{%s}Arguments" % ns)
    cwd = action.findall("{%s}WorkingDirectory" % ns)
    if len(args) != 1 or len(cwd) > 1:
        raise UpgradeBlocked("TASK_ACTION_UNEXPECTED")
    if cwd and cwd[0].text:
        if Path(cwd[0].text) != previous.parent:
            raise UpgradeBlocked("WORKDIR_CONFLICT")
        cwd[0].text = str(target.parent)
    args[0].text = subprocess.list2cmdline([str(target), "watch", "--runner-home", str(runner)])
    ET.register_namespace("", ns)
    xml = ET.tostring(root, encoding="utf-8")
    _task_contract(xml, target, runner)
    return xml


class WindowsAdapter:
    def __init__(self, repo: Path) -> None:
        if os.name != "nt" or socket.gethostname().casefold() != "noteri":
            raise UpgradeBlocked("UNAUTHORIZED_HOST")
        # A sessao e o Gateway fornecem worktree exclusivo; nunca usar shell remoto.
        self.repo = repo.resolve(strict=True)
        if not self.repo.joinpath("scripts", "noteri_control_plane_watchdog.py").is_file():
            raise UpgradeBlocked("SOURCE_MISSING")
        import noteri_control_plane_watchdog as watchdog
        import noteri_control_plane_watchdog_uac_launcher as launcher
        self.watchdog, self.launcher = watchdog, launcher
        self.root = watchdog.runtime_root()
        self.metadata_path = watchdog.metadata_path()
        self.source = self.repo / "scripts" / "noteri_control_plane_watchdog.py"
        if self.launcher._path_is_redirect(self.source):
            raise UpgradeBlocked("SOURCE_REDIRECTED")

    def _task(self):
        service = self.watchdog._scheduler()
        return service.GetFolder(self.watchdog.TASK_FOLDER).GetTask(self.watchdog.TASK_LEAF_NAME)

    def inspect(self) -> Snapshot:
        self.launcher._guard_release_location(self.root, self.metadata_path)
        self.launcher._guard_release_location(self.root, self.root / "backups")
        raw = self.metadata_path.read_bytes()
        meta = json.loads(raw)
        old_sha = self.watchdog.validate_source_sha(meta["source_sha"])
        runner = self.watchdog.validate_runner_home(Path(meta["runner_home"]))
        self.launcher._guard_release_location(
            self.root, self.root / "releases" / old_sha / "scripts" / self.source.name)
        release = self.root / "releases" / old_sha / "scripts" / self.source.name
        expected = os.path.normcase(os.path.abspath(release))
        if os.path.normcase(os.path.abspath(meta["release_script"])) != expected:
            raise UpgradeBlocked("METADATA_RELEASE_PATH_MISMATCH")
        data = release.read_bytes()
        digest = _hash(data)
        if digest != meta["release_sha256"]:
            raise UpgradeBlocked("METADATA_DIGEST_MISMATCH")
        task_xml = self._task().Xml.encode("utf-8")
        _task_contract(task_xml, release, runner)
        return Snapshot(old_sha, digest, raw, task_xml, data)

    def verify_source(self, req: Request) -> None:
        observed = subprocess.run(["git", "-C", str(self.repo), "rev-parse", "HEAD"],
                                  capture_output=True, text=True, check=True, timeout=20).stdout.strip()
        if observed != req.target_sha:
            raise UpgradeBlocked("WORKTREE_SHA_MISMATCH")
        origin = subprocess.run(["git", "-C", str(self.repo), "config", "--get", "remote.origin.url"],
                                capture_output=True, text=True, check=True, timeout=20).stdout.strip()
        if origin not in (f"https://github.com/{REPOSITORY}.git", f"https://github.com/{REPOSITORY}",
                          f"git@github.com:{REPOSITORY}.git"):
            raise UpgradeBlocked("REPOSITORY_ORIGIN_MISMATCH")
        if _hash(self.source.read_bytes()) != req.target_digest:
            raise UpgradeBlocked("TARGET_SOURCE_DIGEST_MISMATCH")
        cleanliness = subprocess.run(
            ["git", "-C", str(self.repo), "status", "--porcelain=v1", "--untracked-files=no"],
            capture_output=True, text=True, check=True, timeout=20).stdout.strip()
        if cleanliness:
            raise UpgradeBlocked("WORKTREE_TRACKED_CHANGES")

    def _update(self, xml):
        # TASK_UPDATE | TASK_DONT_ADD_PRINCIPAL_ACE | TASK_IGNORE_REGISTRATION_TRIGGERS
        folder = self.watchdog._scheduler().GetFolder(self.watchdog.TASK_FOLDER)
        user = ET.fromstring(xml.decode("utf-8")).findtext("./{*}Principals/{*}Principal/{*}UserId")
        if not user:
            raise UpgradeBlocked("TASK_USER_MISSING")
        folder.RegisterTask(self.watchdog.TASK_LEAF_NAME, xml.decode("utf-8"),
                            0x04 | 0x10 | 0x20, user, None, self.watchdog.TASK_LOGON_S4U)

    def _metadata(self, data, previous):
        if self.metadata_path.read_bytes() != previous:
            raise UpgradeBlocked("CONCURRENT_METADATA_CHANGE")
        tmp = self.metadata_path.with_suffix(".upgrade.tmp")
        _write_exclusive(tmp, data)
        os.replace(tmp, self.metadata_path)

    def install(self, req):
        self.pending = None
        before = self.baseline
        if not self.launcher.is_admin():
            raise UpgradeBlocked("ADMINISTRATIVE_APPROVAL_REQUIRED")
        meta = json.loads(before.metadata)
        runner = Path(meta["runner_home"])
        previous = Path(meta["release_script"])
        target = self.root / "releases" / req.target_sha / "scripts" / self.source.name
        self.launcher._guard_release_location(self.root, target)
        data = self.source.read_bytes()
        if _hash(data) != req.target_digest:
            raise UpgradeBlocked("TARGET_CHANGED")
        target.parent.mkdir(exist_ok=True, parents=True)
        self.launcher._guard_release_location(self.root, target)
        if not target.exists():
            _write_exclusive(target, data)
        if target.read_bytes() != data:
            raise UpgradeBlocked("TARGET_CONFLICT")
        xml = updated_task_xml(before.task_xml, previous, target, runner)
        meta.update(source_sha=req.target_sha, release_script=str(target),
                    release_sha256=req.target_digest, installed_at=self.watchdog.now_iso())
        new = json.dumps(meta, sort_keys=True).encode()
        if not same_xml(updated_task_xml(xml, target, previous, runner), before.task_xml):
            raise UpgradeBlocked("UNEXPECTED_TASK_CHANGE")
        if self.inspect() != before:
            raise UpgradeBlocked("CONCURRENT_TASK_CHANGE")
        self.pending = (xml, new)
        self._update(xml)
        if not same_xml(self._task().Xml.encode(), xml):
            raise UpgradeBlocked("TASK_READBACK_MISMATCH")
        self._metadata(new, before.metadata)

    def restore(self, saved):
        if self.pending is None:
            return
        xml, new = self.pending
        current = self._task().Xml.encode()
        self.launcher._guard_release_location(self.root, self.metadata_path)
        self.launcher._guard_release_location(self.root, self.root / "backups")
        raw = self.metadata_path.read_bytes()
        if raw not in (saved.metadata, new):
            raise UpgradeBlocked("ROLLBACK_METADATA_CONFLICT")
        if not same_xml(current, saved.task_xml):
            if not same_xml(current, xml):
                raise UpgradeBlocked("ROLLBACK_TASK_CONFLICT")
            self._update(saved.task_xml)
        if raw != saved.metadata:
            self._metadata(saved.metadata, new)
        if not same_xml(self._task().Xml.encode(), saved.task_xml):
            raise UpgradeBlocked("ROLLBACK_TASK_MISMATCH")


def same_xml(left, right):
    def tree(data):
        return ET.canonicalize(data.decode("utf-8"), strip_text=True, rewrite_prefixes=True)
    return tree(left) == tree(right)


def governed_launch(repo, request, verify_grant):
    """In-process Gateway entry only. Authority comes from the trusted caller."""
    request.validate()
    adapter = WindowsAdapter(repo)
    launcher = adapter.launcher

    def apply(root, sha):
        if root != adapter.repo or sha != request.target_sha:
            raise UpgradeBlocked("SCOPE_CHANGED")
        if verify_grant(request) is not True:
            raise UpgradeBlocked("SESSION_OR_VERSION_NOT_AUTHORIZED")
        return transact(adapter, request, adapter.root, authorized=True, confirm=CONFIRM)

    return launcher.launch(repo_root=adapter.repo, source_sha=request.target_sha,
                           metadata_path=adapter.metadata_path, confirm=launcher.LAUNCH_CONFIRM,
                           timeout_seconds=180, gateway_upgrade=apply)
