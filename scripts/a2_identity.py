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


def provision_local(session):
    import ctypes
    import win32crypt
    host = socket.gethostname().upper()
    if os.name != "nt" or host not in ROLES or not ctypes.windll.shell32.IsUserAnAdmin():
        raise PermissionError("local administrator required")
    role = ROLES[host]
    with session.exclusive_enrollment(host=host,role=role,root=str(ROOT)) as grant:
        if not (grant.session_validated is True and grant.dedicated_account is True
                and grant.acl_verified is True and grant.inventory_verified is True
                and grant.independent_review is True and ROOT.resolve(strict=True)==ROOT
                and grant.consume_once() is True):
            raise PermissionError("admission required")
        entropy = ("PC24x7/A2/enroll/v1/"+role).encode()
        # User-bound Windows DPAPI, no machine-wide decryption flag or interactive prompt.
        return _enroll(ROOT,role,
            lambda data: win32crypt.CryptProtectData(data,role,entropy,None,None,1),
            lambda data: win32crypt.CryptUnprotectData(data,entropy,None,None,1)[1])
