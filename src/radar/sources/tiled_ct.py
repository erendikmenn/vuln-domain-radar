"""Tiled Certificate Transparency logs (C2SP static-ct-api).

Google and Let's Encrypt now run only tiled logs: instead of a get-entries
API, entries are served as immutable files of 256 entries each.

- ``<url>checkpoint``: signed note; line 2 is the tree size.
- ``<url>tile/data/<N>``: entries [256N, 256N+256) as concatenated TileLeaf
  structures. ``<N>.p/<W>`` is a partial tile of W entries at the log head.
- ``<url>tile/names/<N>``: optional (Sunlight logs: Let's Encrypt, Geomys)
  JSON lines with just the DNS names, ~50x smaller than the data tile.

Specs: https://c2sp.org/static-ct-api, https://c2sp.org/tlog-tiles,
https://github.com/FiloSottile/sunlight/blob/main/names-tiles.md
"""

from __future__ import annotations

import json
import struct
from collections.abc import Iterator

TILE_WIDTH = 256
X509_ENTRY = 0
PRECERT_ENTRY = 1
SAN_OID = b"\x06\x03\x55\x1d\x11"  # id-ce-subjectAltName
DNS_NAME_TAG = 0x82  # GeneralName dNSName [2] IMPLICIT IA5String


def parse_checkpoint(text: str) -> tuple[str, int]:
    """Return (origin, tree_size). The signature is not verified: we only tail."""
    lines = text.split("\n")
    if len(lines) < 3 or not lines[1].isdigit():
        raise ValueError("malformed checkpoint")
    return lines[0], int(lines[1])


def tile_path(n: int, width: int | None = None) -> str:
    """Tile index -> path element: 1234067 -> 'x001/x234/067'."""
    if n < 0:
        raise ValueError("negative tile index")
    groups = []
    while True:
        groups.append(n % 1000)
        n //= 1000
        if n == 0:
            break
    groups.reverse()
    path = "/".join([*(f"x{g:03d}" for g in groups[:-1]), f"{groups[-1]:03d}"])
    if width is not None:
        if not 0 < width < TILE_WIDTH:
            raise ValueError("partial tile width must be 1..255")
        path += f".p/{width}"
    return path


def _u16(buf: bytes, off: int) -> int:
    return struct.unpack_from(">H", buf, off)[0]


def _u24(buf: bytes, off: int) -> int:
    hi, lo = struct.unpack_from(">BH", buf, off)
    return (hi << 16) | lo


def iter_leaves(buf: bytes) -> Iterator[tuple[int, int, int, int]]:
    """Frame a data tile into (timestamp_ms, entry_type, der_start, der_end).

    The DER range is the certificate for x509 entries and the full
    pre-certificate for precert entries; either loads with cryptography.
    Raises ValueError on a truncated or unknown leaf.
    """
    off, end = 0, len(buf)
    try:
        while off < end:
            ts = struct.unpack_from(">Q", buf, off)[0]
            entry_type = _u16(buf, off + 8)
            off += 10
            if entry_type == X509_ENTRY:
                n = _u24(buf, off)
                der_start, der_end = off + 3, off + 3 + n
                off = der_end
                off += 2 + _u16(buf, off)  # CTExtensions
            elif entry_type == PRECERT_ENTRY:
                off += 32  # issuer_key_hash
                off += 3 + _u24(buf, off)  # TBSCertificate
                off += 2 + _u16(buf, off)  # CTExtensions
                n = _u24(buf, off)
                der_start, der_end = off + 3, off + 3 + n
                off = der_end
            else:
                raise ValueError(f"unknown entry type {entry_type}")
            off += 2 + _u16(buf, off)  # chain fingerprints
            if off > end:
                raise ValueError("truncated leaf")
            yield ts, entry_type, der_start, der_end
    except struct.error as exc:
        raise ValueError("truncated leaf") from exc


def _der_len(buf: bytes, off: int) -> tuple[int, int]:
    """Decode a DER length at ``off``; return (length, offset after it)."""
    first = buf[off]
    if first < 0x80:
        return first, off + 1
    count = first & 0x7F
    if not 0 < count <= 3:
        raise ValueError("unsupported DER length")
    return int.from_bytes(buf[off + 1 : off + 1 + count], "big"), off + 1 + count


def _extension_end(buf: bytes, oid_pos: int) -> int:
    """End offset of the Extension SEQUENCE that must wrap the OID at ``oid_pos``.

    Guards against SAN-looking bytes inside other fields (e.g. a subject
    string): the OID has to be the first element of a SEQUENCE header.
    """
    for header in (2, 3, 4):  # 30 LL | 30 81 LL | 30 82 LL LL
        start = oid_pos - header
        if start >= 0 and buf[start] == 0x30:
            try:
                length, body = _der_len(buf, start + 1)
            except (ValueError, IndexError):
                continue
            if body == oid_pos:
                return body + length
    raise ValueError("OID not at the start of an Extension")


def _parse_san_at(buf: bytes, off: int, limit: int) -> list[bytes]:
    """Parse the extension body that follows the SAN OID; raise if it does not fit."""
    if buf[off : off + 3] == b"\x01\x01\xff":  # critical = TRUE
        off += 3
    if buf[off] != 0x04:
        raise ValueError("no OCTET STRING")
    octets_len, off = _der_len(buf, off + 1)
    octets_end = off + octets_len
    if buf[off] != 0x30:
        raise ValueError("no GeneralNames SEQUENCE")
    seq_len, off = _der_len(buf, off + 1)
    if off + seq_len != octets_end or octets_end != limit:
        raise ValueError("SAN lengths do not close")
    names = []
    while off < octets_end:
        tag = buf[off]
        length, off = _der_len(buf, off + 1)
        if tag == DNS_NAME_TAG:
            names.append(buf[off : off + length])
        off += length
    if off != octets_end:
        raise ValueError("GeneralName overruns SAN")
    return names


def san_dns_names(buf: bytes, start: int, end: int) -> list[bytes] | None:
    """DNS names from the SAN extension of the certificate DER at buf[start:end].

    A byte-level walk anchored on the SAN OID, ~100x cheaper than a full X.509
    parse. Returns None when no well-formed SAN is found; callers then fall
    back to cryptography. An IP-only SAN yields an empty list.
    """
    pos = buf.find(SAN_OID, start, end)
    while pos != -1:
        try:
            ext_end = _extension_end(buf, pos)
            names = _parse_san_at(buf, pos + len(SAN_OID), ext_end)
            if ext_end <= end:
                return names
        except (ValueError, IndexError):
            pass
        pos = buf.find(SAN_OID, pos + 1, end)
    return None


def leaf_names(buf: bytes, start: int, end: int) -> set[str]:
    """All DNS names of one leaf, lowercased, wildcard prefix removed."""
    raw = san_dns_names(buf, start, end)
    if raw is not None:
        return {n.decode("ascii", "replace").lower().lstrip("*.") for n in raw}
    from cryptography import x509

    from radar.sources.ct import cert_domains

    try:
        return cert_domains(x509.load_der_x509_certificate(buf[start:end]))
    except ValueError:
        return set()


def names_tile_entries(body: bytes) -> Iterator[tuple[int, list[str]]]:
    """(timestamp_ms, dns_names) per line of a names tile, in entry order."""
    for line in body.splitlines():
        if not line:
            continue
        item = json.loads(line)
        names = item.get("DNS") or []
        cn = (item.get("Subject") or {}).get("CommonName")
        if cn and "." in cn:
            names = [*names, cn]
        yield item.get("Timestamp", 0), [n.lower().lstrip("*.") for n in names]
