"""Certificate Transparency source (RFC 6962 logs).

Every publicly trusted TLS certificate is written to CT logs within seconds of
issuance. A researcher preparing a disclosure site almost always gets a cert,
so polling the head of the logs catches new names in near real time.

Only classic RFC 6962 logs (``/ct/v1/get-entries``) are supported here; tiled
"static CT API" logs need a separate reader.
"""

from __future__ import annotations

import base64
import logging
import struct
import time
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime

import httpx
from cryptography import x509
from cryptography.x509.oid import NameOID

from radar.sources import DomainEvent

LOG_LIST_URL = "https://www.gstatic.com/ct/log_list/v3/log_list.json"

X509_ENTRY = 0
PRECERT_ENTRY = 1


@dataclass
class CTLog:
    description: str
    url: str  # base URL ending with "/"


def _read_u24(buf: bytes, offset: int) -> tuple[int, int]:
    (hi, lo) = struct.unpack(">BH", buf[offset : offset + 3])
    return (hi << 16) | lo, offset + 3


def parse_entry(leaf_input_b64: str, extra_data_b64: str) -> tuple[datetime, x509.Certificate]:
    """Decode one get-entries item into (timestamp, certificate)."""
    leaf = base64.b64decode(leaf_input_b64)
    # MerkleTreeLeaf: version(1) leaf_type(1) TimestampedEntry
    timestamp_ms = struct.unpack(">Q", leaf[2:10])[0]
    entry_type = struct.unpack(">H", leaf[10:12])[0]
    ts = datetime.fromtimestamp(timestamp_ms / 1000, tz=UTC)

    if entry_type == X509_ENTRY:
        length, off = _read_u24(leaf, 12)
        der = leaf[off : off + length]
    elif entry_type == PRECERT_ENTRY:
        # The leaf only holds the TBS part; the full precertificate is the
        # first item of PrecertChainEntry in extra_data.
        extra = base64.b64decode(extra_data_b64)
        length, off = _read_u24(extra, 0)
        der = extra[off : off + length]
    else:
        raise ValueError(f"unknown CT entry type {entry_type}")

    return ts, x509.load_der_x509_certificate(der)


def cert_domains(cert: x509.Certificate) -> set[str]:
    names: set[str] = set()
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        names.update(san.value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        pass
    for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME):
        value = attr.value if isinstance(attr.value, str) else attr.value.decode()
        if "." in value:
            names.add(value)
    return {n.lower().lstrip("*.") for n in names}


def usable_logs(client: httpx.Client) -> list[CTLog]:
    data = client.get(LOG_LIST_URL).raise_for_status().json()
    logs: list[CTLog] = []
    for operator in data.get("operators", []):
        for log in operator.get("logs", []):
            if "usable" in log.get("state", {}):
                url = log["url"] if log["url"].endswith("/") else log["url"] + "/"
                logs.append(CTLog(description=log.get("description", url), url=url))
    return logs


def tree_size(client: httpx.Client, log: CTLog) -> int:
    return client.get(log.url + "ct/v1/get-sth").raise_for_status().json()["tree_size"]


def fetch_entries(
    client: httpx.Client, log: CTLog, start: int, end: int
) -> Iterator[tuple[int, DomainEvent]]:
    """Yield (index, event) for entries in [start, end]. Logs may return fewer."""
    resp = client.get(log.url + "ct/v1/get-entries", params={"start": start, "end": end})
    resp.raise_for_status()
    for i, entry in enumerate(resp.json().get("entries", [])):
        index = start + i
        try:
            ts, cert = parse_entry(entry["leaf_input"], entry.get("extra_data", ""))
        except Exception:  # malformed entries should not stop the stream
            continue
        issuer = cert.issuer.rfc4514_string()
        for domain in cert_domains(cert):
            yield index, DomainEvent(
                domain=domain,
                source="ct",
                seen_at=ts,
                extra={"log": log.description, "issuer": issuer},
            )


def poll_log(
    client: httpx.Client,
    log: CTLog,
    last_index: int | None,
    batch: int = 256,
    backfill: int = 1000,
    max_entries: int = 20000,
    time_budget: float | None = None,
) -> Iterator[tuple[int, DomainEvent]]:
    """Read new entries since ``last_index`` (or the last ``backfill`` on first run).

    ``time_budget`` (seconds) stops before the next batch once exceeded, so one
    slow or rate-limiting log cannot eat the whole run; the caller saves the
    last index and the next run carries on from there.
    """
    deadline = time.monotonic() + time_budget if time_budget else None
    size = tree_size(client, log)
    start = (last_index + 1) if last_index is not None else max(0, size - backfill)
    if size - start > 2 * max_entries:
        # Busy classic logs grow ~900k entries/hour, far more than one run
        # reads. Reading stale entries forever would make the radar later
        # and later, so jump to the head and accept the gap.
        logging.getLogger("radar").warning(
            "%s: %d entries behind, skipping ahead", log.description, size - start
        )
        start = size - max_entries
    stop = min(size - 1, start + max_entries - 1)
    while start <= stop:
        if deadline is not None and time.monotonic() > deadline:
            return
        end = min(stop, start + batch - 1)
        got_any = False
        last_seen = start - 1
        for index, event in fetch_entries(client, log, start, end):
            got_any = True
            last_seen = max(last_seen, index)
            yield index, event
        if not got_any:
            # Entries may be all unparsable or the log may truncate; move on.
            last_seen = end
        start = last_seen + 1
