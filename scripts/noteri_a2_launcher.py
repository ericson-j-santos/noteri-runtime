"""Noteri A2: instalação e encaminhamento de uma única operação."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import types

# 01 Parâmetros fixos
ROOT = Path(r"C:\Program Files\PC24x7")
BUNDLE = ROOT / "EnrollmentA2"
PYTHON = ROOT / "python.exe"
OP = "A2_ENROLL_IDENTITY"
FILES = {
    "noteri_admin_actuator.py": "248d2d087b6d12cc3d0056759d261d858aaff62e511c0879c852b637e49c8128",
    "a2_identity.py": "8be56171264de1648fbfb5c8b042c0c6a77d9bbcf5d1f0c1f240305f20045881",
}
LAUNCHER = "noteri_a2_launcher.py"


# 02 Processamento
def require(ok):
    if not ok:
        raise PermissionError("A2_BLOCKED")


def plain(path):
    require(path.resolve(strict=True) == path)
    return path


def checked(path, digest):
    raw = plain(path).read_bytes().replace(b"\r\n", b"\n")
    require(hashlib.sha256(raw).hexdigest() == digest)
    return raw


def install(source, verified_launcher):
    # Apenas pelo instalador administrativo aprovado, sem registrar outra tarefa.
    require(os.name == "nt" and socket.gethostname().upper() == "NOTERI")
    require(ctypes.windll.shell32.IsUserAnAdmin() and sys.flags.isolated)
    plain(ROOT)
    plain(PYTHON)
    items = {n:checked(source/n,h) for n,h in FILES.items()}
    items[LAUNCHER] = verified_launcher
    return stage(items)


def stage(items):
    created = []
    try:
        for folder in (BUNDLE,ROOT/"Maintenance"):
            if not folder.exists():
                folder.mkdir()
                created.append(folder)
            require(plain(folder).is_dir())
        for name in (*FILES, LAUNCHER):
            path = BUNDLE/name
            data = items[name]
            if not path.exists():
                with path.open("xb") as out:
                    created.append(path)
                    out.write(data)
                    out.flush()
                    os.fsync(out.fileno())
            require(plain(path).read_bytes() == data)
        return {"installed":True,"changed":bool(created)}
    except Exception:
        for path in reversed(created):
            if path.is_dir():
                path.rmdir()
            else:
                path.unlink()
        raise


def module(name):
    path = BUNDLE/name
    code = checked(path, FILES[name])
    m = types.ModuleType(path.stem)
    m.__file__ = str(path)
    exec(compile(code,str(path),"exec"),m.__dict__)
    return m


def dispatch():
    require(os.name == "nt" and socket.gethostname().upper()=="NOTERI")
    require(sys.flags.isolated and Path(sys.executable)==plain(PYTHON))
    require(Path(__file__).absolute()==plain(BUNDLE/LAUNCHER))
    require(sys.argv[1:] in (["--request"],["--enroll"]))
    identity = module("a2_identity.py")
    actuator = module("noteri_admin_actuator.py")
    # No fallback to another operation, role, user-supplied path or secret.
    if sys.argv[1:] == ["--enroll"]:
        require(ctypes.windll.shell32.IsUserAnAdmin())
        return actuator.execute(OP)
    require(not ctypes.windll.shell32.IsUserAnAdmin())
    # Never display UAC in session 0 or without an independent signed grant.
    session = ctypes.c_ulong()
    kernel = ctypes.windll.kernel32
    require(kernel.ProcessIdToSessionId(os.getpid(),ctypes.byref(session)) and session.value)
    require(session.value == kernel.WTSGetActiveConsoleSessionId())
    verify_request(identity)
    shell = ctypes.windll.shell32.ShellExecuteW
    shell.restype = ctypes.c_void_p
    args = subprocess.list2cmdline(["-I","-B",str(BUNDLE/LAUNCHER),"--enroll"])
    require((shell(None,"runas",str(PYTHON),args,str(BUNDLE),1) or 0)>32)
    return {"requested":True,"enrollment_verified":False}


def verify_request(identity):
    import time
    key,payload,signature = identity._read_authority()
    require(len(key)==32 and any(key))
    identity.Ed25519PublicKey.from_public_bytes(key).verify(
        signature,b"PC24x7/enrollment/v1\0"+payload)
    values=json.loads(payload)
    require(json.dumps(values,sort_keys=True,separators=(",",":"),allow_nan=False).encode()==payload)
    grant=types.SimpleNamespace(**values)
    identity._admit(grant,"NOTERI",identity._account_sid(),time.time())
    require(isinstance(grant.session_id,str) and grant.session_id.strip())
    marker=plain(ROOT/"Maintenance")/("used-"+hashlib.sha256(grant.session_id.encode()).hexdigest())
    require(not marker.exists())


if __name__ == "__main__":
    try:
        print(json.dumps(dispatch()))
    except Exception:
        print('{"result":"A2_BLOCKED"}')
        sys.exit(2)
