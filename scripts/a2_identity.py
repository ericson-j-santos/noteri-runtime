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
