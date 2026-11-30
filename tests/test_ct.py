import base64
import struct
from datetime import UTC, datetime, timedelta

import httpx
import respx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from radar.sources.ct import CTLog, cert_domains, parse_entry, poll_log


def make_cert(names: list[str]) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0])])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")]))
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def u24(n: int) -> bytes:
    return struct.pack(">I", n)[1:]


def x509_leaf(der: bytes, ts_ms: int) -> str:
    leaf = b"\x00\x00" + struct.pack(">Q", ts_ms) + struct.pack(">H", 0) + u24(len(der)) + der
    return base64.b64encode(leaf).decode()


def precert_pair(der: bytes, ts_ms: int) -> tuple[str, str]:
    leaf = b"\x00\x00" + struct.pack(">Q", ts_ms) + struct.pack(">H", 1) + b"\x00" * 32
    extra = u24(len(der)) + der + u24(0)
    return base64.b64encode(leaf).decode(), base64.b64encode(extra).decode()


def test_parse_x509_entry():
    der = make_cert(["react2shell.com", "www.react2shell.com"])
    ts, cert = parse_entry(x509_leaf(der, 1_700_000_000_000), "")
    assert ts.year == 2023
    assert cert_domains(cert) == {"react2shell.com", "www.react2shell.com"}


def test_parse_precert_entry():
    der = make_cert(["*.foobleed.io"])
    leaf, extra = precert_pair(der, 1_700_000_000_000)
    _, cert = parse_entry(leaf, extra)
    assert cert_domains(cert) == {"foobleed.io"}


@respx.mock
def test_poll_log_reads_from_last_index():
    log = CTLog("test", "https://ct.example/log/")
    der = make_cert(["a2shell.com"])
    respx.get("https://ct.example/log/ct/v1/get-sth").mock(
        return_value=httpx.Response(200, json={"tree_size": 12})
    )
    route = respx.get("https://ct.example/log/ct/v1/get-entries").mock(
        return_value=httpx.Response(
            200, json={"entries": [{"leaf_input": x509_leaf(der, 0), "extra_data": ""}] * 2}
        )
    )
    with httpx.Client() as client:
        results = list(poll_log(client, log, last_index=9))
    assert route.calls[0].request.url.params["start"] == "10"
    assert route.calls[0].request.url.params["end"] == "11"
    assert [i for i, _ in results] == [10, 11]
    assert results[0][1].domain == "a2shell.com"


@respx.mock
def test_poll_log_stops_at_time_budget(monkeypatch):
    log = CTLog("slow", "https://ct.example/log/")
    der = make_cert(["a2shell.com"])
    respx.get("https://ct.example/log/ct/v1/get-sth").mock(
        return_value=httpx.Response(200, json={"tree_size": 100})
    )
    route = respx.get("https://ct.example/log/ct/v1/get-entries").mock(
        return_value=httpx.Response(
            200, json={"entries": [{"leaf_input": x509_leaf(der, 0), "extra_data": ""}] * 10}
        )
    )
    clock = iter([0.0, 1.0, 100.0])  # deadline set, first batch ok, then over budget
    monkeypatch.setattr("radar.sources.ct.time.monotonic", lambda: next(clock))
    with httpx.Client() as client:
        results = list(poll_log(client, log, last_index=-1, batch=10, time_budget=30))
    assert route.call_count == 1
    assert [i for i, _ in results] == list(range(10))


@respx.mock
def test_poll_log_skips_ahead_when_far_behind():
    log = CTLog("busy", "https://ct.example/log/")
    der = make_cert(["a.example"])
    respx.get("https://ct.example/log/ct/v1/get-sth").mock(
        return_value=httpx.Response(200, json={"tree_size": 100_000})
    )
    route = respx.get("https://ct.example/log/ct/v1/get-entries").mock(
        return_value=httpx.Response(200, json={"entries": [{"leaf_input": x509_leaf(der, 0), "extra_data": ""}]})
    )
    with httpx.Client() as client:
        first = next(poll_log(client, log, last_index=10, max_entries=1000))
    assert route.calls[0].request.url.params["start"] == "99000"
    assert first[0] == 99000
