import argparse
import struct

from rpcmap import _epm as epm
from rpcmap import cli

RPRN = "12345678-1234-abcd-ef00-0123456789ab"
PAR = "76f03f96-cdfd-44fc-a22c-64950a001209"
ICPR = "91ae6020-9e3c-11cf-8d7c-00aa00c091be"
TSCH = "86d35949-83c9-4044-b424-db363231fd0c"


def lookup_response(entries, status=0, handle=b"\x01" * 20):
    """entries: [(annotation, tower bytes)] -> ept_lookup response stub."""
    out = handle + struct.pack("<I", len(entries)) + struct.pack("<III", len(entries), 0, len(entries))
    for i, (ann, _t) in enumerate(entries):
        a = ann.encode() + b"\x00"
        out += b"\x00" * 16 + struct.pack("<I", 0x20000 + i) + struct.pack("<II", 0, len(a)) + a
        out += b"\x00" * ((4 - len(out) % 4) % 4)
    for _ann, t in entries:
        out += struct.pack("<II", len(t), len(t)) + t
        out += b"\x00" * ((4 - len(out) % 4) % 4)
    return out + struct.pack("<I", status)


def test_tower_roundtrip():
    t = epm.tower(RPRN, 1, 0, 0x07, struct.pack(">H", 49668))
    assert epm.parse_tower(t) == (RPRN, "1.0", ["tcp/49668"])
    t = epm.tower(RPRN, 1, 0, 0x0F, b"\\PIPE\\spoolss\x00")
    assert epm.parse_tower(t)[2] == ["np/\\PIPE\\spoolss"]


def test_parse_lookup_and_merge():
    stub = lookup_response([("Spooler function endpoint", epm.tower(RPRN, 1, 0, 0x07, struct.pack(">H", 49668))),
                            ("", epm.tower(RPRN, 1, 0, 0x0F, b"\\PIPE\\spoolss\x00")),
                            ("odd", epm.tower(PAR, 1, 0, 0x1F, struct.pack(">H", 593)))], status=epm.EPT_S_NOT_REGISTERED)
    handle, eps, status = epm.parse_lookup(stub)
    assert handle == b"\x01" * 20 and status == epm.EPT_S_NOT_REGISTERED and len(eps) == 3
    merged = epm.merge(eps)
    rprn = next(e for e in merged if e.uuid == RPRN)
    assert rprn.bindings == ["tcp/49668", "np/\\PIPE\\spoolss"] and rprn.annotation == "Spooler function endpoint"
    assert rprn.name == "MS-RPRN" and rprn.tag == "coercion"


def fake_eps():
    E = epm.Endpoint
    return [E(RPRN, "1.0", "", ["tcp/49668", "np/\\pipe\\spoolss"]), E(PAR, "1.0", "", ["tcp/49669"]),
            E(ICPR, "0.0", "", ["tcp/49670"]), E(TSCH, "1.0", "", ["tcp/49671", "lrpc/ubpmtaskhostchannel"]),
            E("e3514235-4b06-11d1-ab04-00c04fc2dcd2", "4.0", "", ["tcp/49672"]),
            E("e1af8308-5d1f-11c9-91a4-08002b14a0fa", "3.0", "", ["tcp/135", "http/593"]),
            E("11111111-2222-3333-4444-555555555555", "1.0", "custom app", ["lrpc/private"])]


def args(**kw):
    a = argparse.Namespace(port=135, timeout=1, include_local=False)
    a.__dict__.update(kw)
    return a


def test_findings(monkeypatch):
    monkeypatch.setattr(cli.epm, "dump", lambda *a: fake_eps())
    rows, findings = cli.scan("10.0.0.5", args())
    by = {f.check: f for f in findings}
    assert set(by["rpc-coercion-over-tcp"].evidence["interfaces"]) == {"MS-RPRN", "MS-PAR"}
    assert by["rpc-print-async"].severity == "medium"
    assert "ca" in by["rpc-ca-interface"].detail.lower()
    assert by["rpc-remote-exec-over-tcp"].evidence["interfaces"] == ["MS-TSCH"]
    assert by["rpc-over-http"].evidence["endpoints"] == ["http/593"]
    assert sorted(by["rpc-epm-anonymous"].evidence["roles"]) == ["certificate authority", "domain controller"]
    assert all(r["uuid"] != "11111111-2222-3333-4444-555555555555" for r in rows)  # local-only hidden
    rows, _ = cli.scan("10.0.0.5", args(include_local=True))
    assert any(r["uuid"] == "11111111-2222-3333-4444-555555555555" for r in rows)


def test_unreachable(monkeypatch):
    def boom(*a):
        raise ConnectionRefusedError()
    monkeypatch.setattr(cli.epm, "dump", boom)
    assert cli.scan("10.0.0.5", args()) is None
