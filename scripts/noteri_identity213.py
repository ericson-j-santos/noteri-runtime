"""Local read-only Noteri comparison. Never emit UUIDs or reusable host IDs."""
import ctypes
import hashlib
import json
import socket
import sys
import uuid

REFERENCE = "6d4262aea732331bf36fbf224ec8002c19f21969462505468a05deb42d8fbea4"


def compare(blob,*,digest_only=False):
    if len(blob)<8 or int.from_bytes(blob[4:8],"little")!=len(blob)-8:
        raise ValueError()
    i=8
    values=[]
    while i+4<=len(blob):
        kind,size=blob[i:i+2]
        if size<4 or i+size>len(blob):
            raise ValueError()
        if kind==127:
            break
        if kind==1:
            if size<24:
                raise ValueError()
            raw=blob[i+8:i+24]
            if len(set(raw))<2:
                raise ValueError()
            values.append(raw)
        i=blob.index(b"\x00\x00",i+size)+2
    if len(values)!=1:
        raise ValueError()
    raw=values[0]
    for value in (uuid.UUID(bytes_le=raw),uuid.UUID(bytes=raw)):
        digest=hashlib.sha256(("PC24X7-HOST-V1|"+str(value).upper()).encode()).hexdigest()
        if hashlib.sha256(("host-compare-213-v1|"+digest).encode()).hexdigest()==REFERENCE:
            return "SAME"
    if digest_only:return hashlib.sha256(("PC24X7-HOST-V1|"+str(uuid.UUID(bytes_le=raw)).upper()).encode()).hexdigest()
    return "DISTINCT"


def read(*,digest_only=False):
    if sys.platform!="win32" or socket.gethostname().casefold()!="noteri":
        raise ValueError()
    get=ctypes.windll.kernel32.GetSystemFirmwareTable
    provider=int.from_bytes(b"RSMB","big")
    size=get(provider,0,None,0)
    if not 8<size<=4194304:
        raise ValueError()
    data=ctypes.create_string_buffer(size)
    if get(provider,0,data,size)!=size:
        raise ValueError()
    return compare(data.raw,digest_only=digest_only)


if __name__=="__main__":
    try:
        first=read()
        if first!=read():
            raise ValueError()
        print(json.dumps({"comparison":first}))
    except Exception:
        print('{"comparison":"UNVERIFIED"}')
        sys.exit(3)
