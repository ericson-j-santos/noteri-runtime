"""A2 enrollment library. Invoke only inside an approved local administrator session."""
from pathlib import Path
import base64, hashlib, os, socket
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, PrivateFormat, NoEncryption

ROOT = Path(r"C:\Program Files\PC24x7\Maintenance")
ROLES = {"NOTERI":"GatewayPublicKey", "DESKTOP-PDQK954":"Reviewer954PublicKey"}


def _enroll(directory, role, protect, unprotect):
    # The caller verifies the dedicated identity, directory ACL and inventory.
    path = directory / (role + ".dpapi")
    if path.is_symlink():
        raise PermissionError("redirect")
    created = False
    if not path.exists():
        key = Ed25519PrivateKey.generate()
        blob = protect(key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption()))
        if not blob:
            raise PermissionError("empty protected blob")
        with path.open("xb") as writer:
            writer.write(blob)
            writer.flush()
            os.fsync(writer.fileno())
        created = True
    if path.resolve(strict=True) != path:
        raise PermissionError("redirect")
    restored = Ed25519PrivateKey.from_private_bytes(unprotect(path.read_bytes()))
    public = restored.public_key()
    challenge = os.urandom(32)
    public.verify(restored.sign(challenge), challenge)
    raw = public.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return {"role":role, "created":created, "public":base64.b64encode(raw).decode(),
            "fingerprint":hashlib.sha256(raw).hexdigest()}


def _account_sid():
    import win32api, win32security, win32con
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32con.TOKEN_QUERY)
    try:
        sid = win32security.GetTokenInformation(token, win32security.TokenUser)[0]
        return win32security.ConvertSidToStringSid(sid)
    finally:
        token.Close()


def _admit(grant, host, sid, now):
    if not (host in ROLES and isinstance(sid,str) and sid.startswith("S-1-5-21-")
            and grant.account_sid == sid and grant.host == host and grant.role == ROLES[host]
            and grant.root == str(ROOT) and grant.operation == "A2_ENROLL_IDENTITY"
            and grant.session_validated is True and grant.dedicated_account is True
            and grant.acl_verified is True and grant.inventory_verified is True
            and grant.independent_review is True and grant.session_id
            and grant.issued <= now < grant.expires <= grant.issued + 300):
        raise PermissionError("admission required")


def provision_local(session):
    import time
    import ctypes
    import win32crypt
    host = socket.gethostname().upper()
    if os.name != "nt" or host not in ROLES or not ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError("local administrator required")
    role = ROLES[host]
    sid = _account_sid()
    with session.exclusive_enrollment(host=host,role=role,root=str(ROOT),
            operation="A2_ENROLL_IDENTITY",account_sid=sid) as grant:
        _admit(grant, host, sid, time.time())
        if ROOT.resolve(strict=True)!=ROOT or grant.consume_once() is not True:
            raise PermissionError("admission required")
        _admit(grant, host, _account_sid(), time.time())
        entropy = ("PC24x7/A2/enroll/v1/"+role).encode()
        # User-bound Windows DPAPI, no machine-wide decryption flag or interactive prompt.
        return _enroll(ROOT,role,
            lambda data: win32crypt.CryptProtectData(data,role,entropy,None,None,1),
            lambda data: win32crypt.CryptUnprotectData(data,entropy,None,None,1)[1])


# Bootstrap trust is external to the identities being enrolled.
import json,time
from contextlib import contextmanager
from types import SimpleNamespace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def _read_authority():
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r"SOFTWARE\PC24x7\Enrollment",0,
                         winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        def read(name):
            value,kind=winreg.QueryValueEx(key,name)
            if kind!=winreg.REG_SZ or len(value)>16384:
                raise PermissionError("invalid authorization")
            return base64.b64decode(value,validate=True)
        return read("BootstrapReviewer"),read("Payload"),read("Signature")


def _windows_identity():
    import ctypes
    if os.name!="nt" or not ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError("administrator token required")
    import win32api,win32security,win32con
    token=win32security.OpenProcessToken(win32api.GetCurrentProcess(),win32con.TOKEN_QUERY)
    try:
        if not win32security.GetTokenInformation(token,win32security.TokenElevation):
            raise PermissionError("elevation required")
    finally:
        token.Close()
    return socket.gethostname().upper(),_account_sid()


@contextmanager
def _exclusive(path):
    if path.is_symlink() or path.resolve()!=path:
        raise PermissionError("invalid lock")
    with path.open("a+b") as f:
        f.seek(0)
        if os.name=="nt":
            import msvcrt
            msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        else:
            import fcntl
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        yield


class WindowsEnrollment:
    @contextmanager
    def exclusive_enrollment(self, **scope):
        host,sid=_windows_identity()
        if host not in ROLES or scope!=dict(host=host,account_sid=sid,root=str(ROOT),
                role=ROLES[host],operation="A2_ENROLL_IDENTITY"):
            raise PermissionError("scope mismatch")
        authority=_read_authority()
        key,payload,signature=authority
        if len(key)!=32 or not any(key):
            raise PermissionError("invalid reviewer")
        Ed25519PublicKey.from_public_bytes(key).verify(signature,b"PC24x7/enrollment/v1\0"+payload)
        fields=json.loads(payload)
        if json.dumps(fields,sort_keys=True,separators=(",",":"),allow_nan=False).encode()!=payload:
            raise PermissionError("noncanonical grant")
        grant=SimpleNamespace(**fields)
        _admit(grant,host,sid,time.time())
        if (not isinstance(grant.session_id,str) or not grant.session_id.strip()
                or ROOT.resolve(strict=True)!=ROOT or not ROOT.is_dir()):
            raise PermissionError("bootstrap not ready")
        marker=ROOT/("used-"+hashlib.sha256(grant.session_id.encode()).hexdigest())
        with _exclusive(ROOT/"enrollment.lock"):
            active=True
            def consume():
                if not active or _windows_identity()!=(host,sid) or _read_authority()!=authority:
                    return False
                _admit(SimpleNamespace(**fields),host,sid,time.time())
                try:
                    with marker.open("xb") as out:
                        out.write(hashlib.sha256(payload).digest())
                        out.flush()
                        os.fsync(out.fileno())
                except FileExistsError:
                    return False
                return True
            grant.consume_once=consume
            try:
                yield grant
            finally:
                active=False
