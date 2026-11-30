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


# --- polling ------------------------------------------------------------------

import httpx  # noqa: E402
import respx  # noqa: E402

from radar.sources.tiled_ct import RateLimited, TiledLog, poll_tiled_log, usable_tiled_logs  # noqa: E402

LOG = TiledLog("Test Log", "https://mon.example/2027h1/")


def names_tile(first_index: int, count: int, hits: dict[int, str] | None = None) -> bytes:
    hits = hits or {}
    lines = [
        json.dumps({"Timestamp": 1_796_000_000_000 + i, "DNS": [hits.get(i, f"site{i}.example")]})
        for i in range(first_index, first_index + count)
    ]
    return "\n".join(lines).encode()


def mock_log(size: int, tiles: dict[str, bytes | int]):
    respx.get(LOG.url + "checkpoint").mock(
        return_value=httpx.Response(200, text=f"mon.example/2027h1\n{size}\nAAAA\n\n— sig\n")
    )
    for path, body in tiles.items():
        resp = httpx.Response(body) if isinstance(body, int) else httpx.Response(200, content=body)
        respx.get(LOG.url + "tile/" + path).mock(return_value=resp)
    respx.get(url__startswith=LOG.url + "tile/").mock(return_value=httpx.Response(404))


def run(last_index, **kw):
    with httpx.Client() as client:
        return list(poll_tiled_log(client, LOG, last_index, workers=4, **kw))


@respx.mock
def test_first_run_starts_near_head_and_keeps_only_prefiltered_names():
    mock_log(256 * 10 + 5, {
        f"names/00{n}": names_tile(256 * n, 256, {256 * 8 + 3: "www.nfs2shell.com"}) for n in range(6, 10)
    })
    out = run(None, backfill_tiles=4)
    assert out[-1][0] == 256 * 10 - 1
    events = [e for _, evs in out for e in evs]
    assert [e.domain for e in events] == ["www.nfs2shell.com"]
    assert events[0].source == "ct" and events[0].extra["log"] == "Test Log"


@respx.mock
def test_resume_mid_tile_then_partial_tail():
    mock_log(256 * 10 + 5, {
        "names/009": names_tile(256 * 9, 256, {256 * 9 + 50: "old2shell.com", 256 * 9 + 150: "new2shell.com"}),
        "names/010.p/5": names_tile(256 * 10, 5, {256 * 10 + 4: "tail2shell.com"}),
    })
    out = run(256 * 9 + 99)
    assert [(done, [e.domain for e in evs]) for done, evs in out] == [(2559, ["new2shell.com"])]
    out = run(2559)
    assert [(done, [e.domain for e in evs]) for done, evs in out] == [(2564, ["tail2shell.com"])]
    assert run(2564) == []


@respx.mock
def test_falls_back_to_data_tiles_when_names_are_missing():
    data = b"".join(
        x509_tile_leaf(make_cert(["redis2shell.io"] if i == 7 else [f"s{i}.example"]), 1_796_000_000_000)
        for i in range(256)
    )
    mock_log(256 * 3, {"data/002": data})
    out = run(256 * 2 - 1)
    assert [e.domain for _, evs in out for e in evs] == ["redis2shell.io"]
    assert out[-1][0] == 256 * 3 - 1


@respx.mock
def test_unreadable_tiles_fall_back_to_data_or_are_skipped():
    data = b"".join(
        x509_tile_leaf(make_cert(["redis2shell.io"] if i == 3 else [f"s{i}.example"]), 1_796_000_000_000)
        for i in range(256)
    )
    mock_log(256 * 4, {
        "names/000": names_tile(0, 256),
        "names/001": b"{not json",            # bad names tile -> data tile
        "data/001": data,
        "names/002": names_tile(512, 200),    # short tile: warn, keep going
        # tile 3 missing in both forms -> skipped, not stuck
    })
    out = run(-1)
    assert out[-1][0] == 256 * 4 - 1
    assert [e.domain for _, evs in out for e in evs] == ["redis2shell.io"]


@respx.mock
def test_rate_limit_raises():
    mock_log(256 * 4, {"names/000": 429})
    with pytest.raises(RateLimited):
        run(-1)


@respx.mock
def test_deadline_stops_before_reading():
    mock_log(256 * 4, {f"names/00{n}": names_tile(256 * n, 256) for n in range(4)})
    assert run(-1, deadline=0.0) == []


@respx.mock
def test_far_behind_skips_ahead():
    mock_log(256 * 100, {f"names/0{n}": names_tile(256 * n, 256) for n in range(90, 100)})
    out = run(-1, max_tiles=10)
    assert out[-1][0] == 256 * 100 - 1


@respx.mock
def test_usable_tiled_logs_keeps_future_shards_and_drops_ended():
    def shard(name, end):
        return {"description": name, "monitoring_url": f"https://mon.example/{name}",
                "state": {"usable": {}}, "temporal_interval": {"end_exclusive": end}}

    respx.get("https://www.gstatic.com/ct/log_list/v3/log_list.json").mock(
        return_value=httpx.Response(200, json={"operators": [
            {"name": "Let's Encrypt", "tiled_logs": [
                shard("2026h1", "2026-06-01T00:00:00Z"), shard("2027h1", "2027-06-01T00:00:00Z")]},
            {"name": "Google", "tiled_logs": [shard("g2027h1", "2027-06-01T00:00:00Z")]},
        ]})
    )
    with httpx.Client() as client:
        logs = usable_tiled_logs(client, now=datetime(2026, 11, 30, tzinfo=UTC))
    assert [(l.description, l.url) for l in logs] == [("2027h1", "https://mon.example/2027h1/")]
