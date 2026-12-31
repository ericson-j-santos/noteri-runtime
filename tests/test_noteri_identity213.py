import sys
from pathlib import Path
import uuid, hashlib
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
import noteri_identity213 as m

def test_compare(monkeypatch):
    u=uuid.UUID("01234567-89ab-cdef-1234-56789abcdef0")
    def table(x):
        b=bytes([1,24])+bytes(6)+x+bytes(2)
        return bytes(4)+len(b).to_bytes(4,"little")+b
    assert m.compare(table(u.bytes_le))=="DISTINCT"
    h=hashlib.sha256(("PC24X7-HOST-V1|"+str(u).upper()).encode()).hexdigest()
    monkeypatch.setattr(m,"REFERENCE",hashlib.sha256(("host-compare-213-v1|"+h).encode()).hexdigest())
    for x in (u.bytes,u.bytes_le):
        assert m.compare(table(x))=="SAME"
    for b in (table(bytes(16)),table(bytes([255])*16),table(u.bytes)[:-1]):
        with pytest.raises(ValueError):
            m.compare(b)
