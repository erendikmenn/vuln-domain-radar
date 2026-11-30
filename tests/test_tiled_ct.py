import json
import struct
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from radar.sources.tiled_ct import (
    iter_leaves,
    leaf_names,
    names_tile_entries,
    parse_checkpoint,
    san_dns_names,
    tile_path,
)


def make_cert(names, cn=None, critical=False, ips=(), decoy_ou=False) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, cn or (names[0] if names else "x"))]
    if decoy_ou:
        # OID bytes of subjectAltName inside a subject string must not confuse the walk.
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "\x06\x03\x55\x1d\x11\x04\x02\x30\x00"))
    now = datetime.now(UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name(attrs))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]))
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
    )
    if names or ips:
        import ipaddress

        general = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
        builder = builder.add_extension(x509.SubjectAlternativeName(general), critical)
    return builder.sign(key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def u24(n: int) -> bytes:
    return struct.pack(">I", n)[1:]


EXT = struct.pack(">H", 8) + b"\x00\x00\x05" + (42).to_bytes(5, "big")


def x509_tile_leaf(der: bytes, ts: int) -> bytes:
    fps = b"\x11" * 64
    return struct.pack(">QH", ts, 0) + u24(len(der)) + der + EXT + struct.pack(">H", len(fps)) + fps


def precert_tile_leaf(der: bytes, ts: int) -> bytes:
    tbs = b"\x30\x03\x02\x01\x01"  # dummy; readers must skip it, not parse it
    fps = b"\x22" * 32
    return (
        struct.pack(">QH", ts, 1) + b"\xaa" * 32 + u24(len(tbs)) + tbs + EXT
        + u24(len(der)) + der + struct.pack(">H", len(fps)) + fps
    )


@pytest.mark.parametrize(
    ("n", "width", "path"),
    [(0, None, "000"), (255, None, "255"), (1234, None, "x001/234"),
     (1234067, None, "x001/x234/067"), (5, 17, "005.p/17")],
)
def test_tile_path(n, width, path):
    assert tile_path(n, width) == path


def test_tile_path_rejects_bad_width():
    with pytest.raises(ValueError):
        tile_path(1, 256)


def test_parse_checkpoint_ignores_signatures():
    text = "log.example/2027h1\n1551020698\nAAAA=\n\n— log.example/2027h1 abc=\n— grease.invalid xyz=\n"
    assert parse_checkpoint(text) == ("log.example/2027h1", 1551020698)
    with pytest.raises(ValueError):
        parse_checkpoint("origin\nnot-a-number\nhash\n")


def test_iter_leaves_frames_both_entry_types():
    a = make_cert(["a2shell.com", "www.a2shell.com"])
    b = make_cert(["b.example"])
    tile = x509_tile_leaf(a, 1000) + precert_tile_leaf(b, 2000)
    leaves = list(iter_leaves(tile))
    assert [(ts, t) for ts, t, _, _ in leaves] == [(1000, 0), (2000, 1)]
    assert tile[leaves[0][2]:leaves[0][3]] == a
    assert tile[leaves[1][2]:leaves[1][3]] == b
    assert leaf_names(tile, *leaves[0][2:]) == {"a2shell.com", "www.a2shell.com"}


def test_iter_leaves_rejects_truncation():
    tile = x509_tile_leaf(make_cert(["a.example"]), 1)
    with pytest.raises(ValueError):
        list(iter_leaves(tile[:-5]))


@pytest.mark.parametrize(
    "kwargs",
    [
        {"names": ["one.example", "*.two.example"]},
        {"names": ["crit.example"], "critical": True},
        {"names": ["mixed.example"], "ips": ["192.0.2.1", "2001:db8::1"]},
        {"names": ["decoy.example"], "decoy_ou": True},
        {"names": ["long-" + "a" * 60 + f".n{i}.example" for i in range(40)], "cn": "long.example"},  # long-form lengths
    ],
)
def test_san_walk_matches_cryptography(kwargs):
    der = make_cert(**kwargs)
    walked = san_dns_names(der, 0, len(der))
    expected = x509.load_der_x509_certificate(der).extensions.get_extension_for_class(
        x509.SubjectAlternativeName
    ).value.get_values_for_type(x509.DNSName)
    assert [n.decode() for n in walked] == expected


def test_no_san_falls_back_to_common_name():
    der = make_cert([], cn="only-cn.example")
    assert san_dns_names(der, 0, len(der)) is None
    assert leaf_names(der, 0, len(der)) == {"only-cn.example"}


def test_names_tile_entries():
    body = "\n".join(
        json.dumps(x)
        for x in [
            {"Timestamp": 1, "Subject": {"CommonName": "WWW.Foo2Shell.com"}, "DNS": ["*.Foo2Shell.com"]},
            {"Timestamp": 2},
        ]
    ).encode()
    assert list(names_tile_entries(body)) == [
        (1, ["foo2shell.com", "www.foo2shell.com"]),
        (2, []),
    ]
