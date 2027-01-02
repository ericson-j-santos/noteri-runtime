"""PC24x7 A2. No key generation, elevation, subprocess or runner launch."""
# 01 Parâmetros
import base64
import hashlib
import json
import os
import socket
import time
from contextlib import contextmanager
from pathlib import Path

MAINTENANCE_API = 1
ROOT = Path(r"C:\Program Files\PC24x7\Maintenance")
REPO = "ericson-j-santos/desktop-pc24x7-runtime"
RUN = 53042268835
HEAD = "431e8962452c90977b4ee65fc8ddb7351467d097"
UPGRADE = "UPGRADE-NOTERI-WATCHDOG-TRANSACTIONAL"
TTL = 300

# 02 Processamento
def require(ok):
    if ok is not True:
        raise PermissionError("A2_DENIED")


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def keys():
    import winreg
    require(os.name == "nt" and socket.gethostname().upper() == "NOTERI")
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\PC24x7\Maintenance", 0,
                        winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        return [base64.b64decode(winreg.QueryValueEx(key,n)[0],validate=True)
                for n in ("GatewayPublicKey","Reviewer954PublicKey")]


def fresh(p):
    require(type(p["issued"]) is int and type(p["expires"]) is int and
            p["issued"] <= time.time() < p["expires"] <= p["issued"] + TTL)


def checked(path):
    require(path.resolve(strict=True) == path)
    return path


def read_grant(kind):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    trusted = keys()
    require(len(set(trusted)) == 2 and all(len(k)==32 and any(k) for k in trusted))
    with checked(ROOT/(kind+".json")).open("rb") as f:
        data=f.read(65537)
    require(len(data)<=65536)
    envelope=json.loads(data)
    p=envelope["payload"]
    for key,role in zip(trusted,("gateway","review954")):
        Ed25519PublicKey.from_public_bytes(key).verify(
            base64.b64decode(envelope[role],validate=True),
            b"PC24x7/A2/v1/"+role.encode()+b"\0"+canonical(p))
    require(p["kind"]==kind and p["host"]=="Noteri" and p["profile"]=="NORMAL"
            and p["session_validated"] is True and p["independent_review"] is True
            and isinstance(p["session_id"],str) and bool(p["session_id"].strip()))
    fresh(p)
    return p


def reserve(p,identity,request):
    require(canonical(read_grant(p["kind"]))==canonical(p))
    marker=hashlib.sha256(canonical(identity)).hexdigest()
    directory=checked(ROOT/"reservations")
    with (directory/(marker+".json")).open("xb") as out:
        out.write(canonical(dict(request=request,grant_digest=hashlib.sha256(canonical(p)).hexdigest())))
        out.flush()
        os.fsync(out.fileno())
    fresh(p)


@contextmanager
def exclusive(name):
    path=checked(ROOT/"reservations")/(name+".lock")
    with path.open("a+b") as f:
        f.seek(0)
        if os.name=="nt":
            import msvcrt
            msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield


class Lease:
    def __init__(self,p):
        self._original=canonical(p)
        self._active=True
        self.issued=p["issued"]
        self.expires=p["expires"]
        self.session_id=p["session_id"]

    def grant(self):
        require(self._active)
        return json.loads(self._original)


class Upgrade(Lease):
    verified=session_validated=independent_review=exclusive=True

    @property
    def scope(self):
        return self.grant()["scope"]

    def consume_once(self):
        p=self.grant()
        s=p["scope"]
        reserve(p,["upgrade",s["old_sha"],s["target_sha"]],s)
        return True


class Snapshot(Lease):
    repository=REPO
    verified=True

    @property
    def run(self):
        return self.grant()["run"]

    @property
    def jobs(self):
        return self.grant()["jobs"]

    @property
    def approval(self):
        return self.grant()["approval"]

    def inspect(self,system):
        return self.grant()["inventory"][system]

    def request_once(self,**request):
        p=self.grant()
        system=request["system"]
        require(system in ("Linux","Windows"))
        attempt=self.run["run_attempt"]
        job=self.approval["jobs"][system]
        require(type(attempt) is int and attempt>=2 and type(job) is int and job>0)
        expected=dict(operation="REGISTER_ISOLATED_1705",repository=REPO,run_id=RUN,
                      head_sha=HEAD,attempt=attempt,job_id=job,system=system,
                      replace=False,restart=False,registration_only=True)
        require(canonical(request)==canonical(expected))
        require(self.run["status"] in ("queued","in_progress") and self.run.get("conclusion") is None
                and self.approval["attempt"]==attempt and len(self.jobs)==2)
        rows=[j for j in self.jobs if j["id"]==job]
        require(len(rows)==1)
        j=rows[0]
        require(j["status"]=="queued" and j.get("conclusion") is None and
                j["run_id"]==RUN and j["head_sha"]==HEAD and j["run_attempt"]==attempt
                and sorted(j["labels"])==sorted(["self-hosted",system,"isolated-ci"]))
        x=self.inspect(system)
        require(all(x[n] is True for n in ("verified","isolated","complete","exactJobAdmission"))
                and x["pending"] is False and x["hosted"] is False and
                all(type(x[k]) is int and x[k]==0 for k in ("cost","count","localCount")))
        reserve(p,[REPO,RUN,attempt,job],expected)


@contextmanager
def authorized_upgrade(**scope):
    require(scope["operation"]==UPGRADE and scope["repository"]=="ericson-j-santos/noteri-runtime"
            and scope["host"]=="Noteri" and scope["restart"] is False)
    p=read_grant("upgrade")
    require(canonical(scope)==canonical(p["scope"]))
    permit=Upgrade(p)
    try:
        with exclusive("upgrade"):
            yield permit
    finally:
        permit._active=False


@contextmanager
def exclusive_snapshot(repository,run_id,timeout=5):
    require(repository==REPO and run_id==RUN and timeout==5)
    p=read_grant("snapshot")
    r=p["run"]
    require(p["repository"]==REPO and r["id"]==RUN and r["head_sha"]==HEAD
            and r["path"]==".github/workflows/ci.yml")
    session=Snapshot(p)
    try:
        with exclusive("snapshot"):
            yield session
    finally:
        session._active=False
