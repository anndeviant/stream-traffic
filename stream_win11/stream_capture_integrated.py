from __future__ import annotations

import argparse
import ipaddress
import json
import os
import queue
import re
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from scapy.all import DNS, DNSQR, DNSRR, AsyncSniffer, IP, IPv6, UDP, conf, get_if_list

try:
    from cryptography.hazmat.primitives import hashes, hmac
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    CRYPTO_AVAILABLE = True
except Exception:
    CRYPTO_AVAILABLE = False

try:
    from artifact_loader import load_service_rules, lookup_app_category
    from predict_service import FlowPredictor
except ModuleNotFoundError:
    from .artifact_loader import load_service_rules, lookup_app_category
    from .predict_service import FlowPredictor

FLOW_ENDREASON_IDLE = "FLOW_ENDREASON_IDLE"
FLOW_ENDREASON_ACTIVE = "FLOW_ENDREASON_ACTIVE"
FLOW_ENDREASON_OTHER = "FLOW_ENDREASON_OTHER"

BINS_LIMITS = [15, 31, 63, 127, 255, 511, 1024]
JAKARTA_TZ = timezone(timedelta(hours=7))
DOMAIN_REGEX = re.compile(
    rb"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", re.IGNORECASE
)
QUIC_V1_INITIAL_SALT = bytes.fromhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a")

SERVICE_RULES: list[dict[str, str]] = []
SERVICE_PROVIDER_BY_APP: dict[str, str] = {}

flows: dict[str, dict] = {}
flows_lock = threading.Lock()

dns_cache: dict[str, dict] = {}
dns_cache_lock = threading.Lock()

packet_queue: queue.Queue = queue.Queue(maxsize=50000)
export_queue: queue.Queue = queue.Queue(maxsize=10000)
stop_event = threading.Event()

stats = {
    "total_udp_all": 0,
    "total_udp_443": 0,
    "total_udp_443_ip": 0,
    "dropped_packet_queue": 0,
    "exported_flows": 0,
    "exported_predictions": 0,
    "prediction_skipped_rule_category": 0,
    "prediction_failed": 0,
    "filtered_unidirectional": 0,
    "filtered_missing_client_initial": 0,
    "forced_end_other": 0,
    "sni_extracted": 0,
    "sni_from_quic": 0,
    "host_from_dns": 0,
}
stats_lock = threading.Lock()

SKIP_PREDICTION_RULE_CATEGORIES = {"default", "unknown"}


class RuntimeConfig:
    def __init__(
        self,
        idle_timeout: float,
        active_timeout: float,
        output_raw: Path,
        output_pred: Path,
    ):
        self.idle_timeout = idle_timeout
        self.active_timeout = active_timeout
        self.output_raw = output_raw
        self.output_pred = output_pred


def sanitize_host(host: str | None) -> str | None:
    value = (host or "").strip().strip(".").lower()
    if not value:
        return None
    return value


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    h = hmac.HMAC(salt, hashes.SHA256())
    h.update(ikm)
    return h.finalize()


def hkdf_expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    prev = b""
    counter = 1
    while len(out) < length:
        hm = hmac.HMAC(prk, hashes.SHA256())
        hm.update(prev + info + bytes([counter]))
        prev = hm.finalize()
        out += prev
        counter += 1
    return out[:length]


def hkdf_expand_label(
    secret: bytes, label: bytes, context: bytes, length: int
) -> bytes:
    full_label = b"tls13 " + label
    info = (
        length.to_bytes(2, "big")
        + bytes([len(full_label)])
        + full_label
        + bytes([len(context)])
        + context
    )
    return hkdf_expand(secret, info, length)


def decode_varint(data: bytes, offset: int) -> tuple[int | None, int]:
    if offset >= len(data):
        return None, offset
    first = data[offset]
    prefix = first >> 6
    size = 1 << prefix
    if offset + size > len(data):
        return None, offset
    value = first & 0x3F
    for i in range(1, size):
        value = (value << 8) | data[offset + i]
    return value, offset + size


def derive_initial_keys(
    dcid: bytes, is_client: bool = True
) -> tuple[bytes, bytes, bytes]:
    initial_secret = hkdf_extract(QUIC_V1_INITIAL_SALT, dcid)
    side_secret = hkdf_expand_label(
        initial_secret,
        b"client in" if is_client else b"server in",
        b"",
        32,
    )
    key = hkdf_expand_label(side_secret, b"quic key", b"", 16)
    iv = hkdf_expand_label(side_secret, b"quic iv", b"", 12)
    hp = hkdf_expand_label(side_secret, b"quic hp", b"", 16)
    return key, iv, hp


def unmask_long_header(
    first_byte: int, pn4: bytes, hp_key: bytes, sample16: bytes
) -> tuple[int | None, bytes | None]:
    cipher = Cipher(algorithms.AES(hp_key), modes.ECB())
    encryptor = cipher.encryptor()
    mask = encryptor.update(sample16) + encryptor.finalize()

    first_unmasked = first_byte ^ (mask[0] & 0x0F)
    pn_len = (first_unmasked & 0x03) + 1
    if pn_len > len(pn4):
        return None, None

    pn = bytes(pn4[i] ^ mask[i + 1] for i in range(pn_len))
    return first_unmasked, pn


def parse_quic_initial_crypto_fragments(
    payload: bytes, is_client: bool = True
) -> list[tuple[int, bytes]]:
    if not CRYPTO_AVAILABLE or len(payload) < 7:
        return []

    first_byte = payload[0]
    if (first_byte & 0x80) == 0 or (first_byte & 0x40) == 0:
        return []
    if (first_byte & 0x30) != 0x00:
        return []

    off = 1
    if off + 4 > len(payload):
        return []
    version = int.from_bytes(payload[off : off + 4], "big")
    off += 4
    if version != 1:
        return []

    dcid_len = payload[off]
    off += 1
    if off + dcid_len > len(payload):
        return []
    dcid = payload[off : off + dcid_len]
    off += dcid_len

    if off >= len(payload):
        return []
    scid_len = payload[off]
    off += 1
    if off + scid_len > len(payload):
        return []
    off += scid_len

    token_len, off = decode_varint(payload, off)
    if token_len is None or off + token_len > len(payload):
        return []
    off += token_len

    length_value, off = decode_varint(payload, off)
    if length_value is None:
        return []

    pn_offset = off
    if pn_offset + 4 > len(payload):
        return []
    sample_offset = pn_offset + 4
    if sample_offset + 16 > len(payload):
        return []

    key, iv, hp = derive_initial_keys(dcid, is_client=is_client)
    first_unmasked, pn = unmask_long_header(
        first_byte,
        payload[pn_offset : pn_offset + 4],
        hp,
        payload[sample_offset : sample_offset + 16],
    )
    if first_unmasked is None or pn is None:
        return []

    pn_len = len(pn)
    if length_value < pn_len:
        return []

    ct_len = length_value - pn_len
    ct_start = pn_offset + pn_len
    ct_end = ct_start + ct_len
    if ct_end > len(payload):
        return []

    pn_int = int.from_bytes(pn, "big")
    nonce = bytearray(iv)
    pn_full = pn_int.to_bytes(len(nonce), "big")
    for i in range(len(nonce)):
        nonce[i] ^= pn_full[i]

    aad = bytearray(payload[: pn_offset + pn_len])
    aad[0] = first_unmasked
    aad[pn_offset : pn_offset + pn_len] = pn

    try:
        plain = AESGCM(key).decrypt(bytes(nonce), payload[ct_start:ct_end], bytes(aad))
    except Exception:
        return []

    fragments: list[tuple[int, bytes]] = []
    i = 0
    while i < len(plain):
        frame_type, i2 = decode_varint(plain, i)
        if frame_type is None:
            break
        i = i2

        if frame_type in (0x00, 0x01):
            continue

        if frame_type in (0x02, 0x03):
            largest_ack, i = decode_varint(plain, i)
            ack_delay, i = decode_varint(plain, i)
            ack_range_count, i = decode_varint(plain, i)
            first_ack_range, i = decode_varint(plain, i)
            if (
                largest_ack is None
                or ack_delay is None
                or ack_range_count is None
                or first_ack_range is None
            ):
                break
            for _ in range(ack_range_count):
                gap, i = decode_varint(plain, i)
                ack_range_len, i = decode_varint(plain, i)
                if gap is None or ack_range_len is None:
                    i = None
                    break
            if i is None:
                break
            if frame_type == 0x03:
                ect0, i = decode_varint(plain, i)
                ect1, i = decode_varint(plain, i)
                ecn_ce, i = decode_varint(plain, i)
                if ect0 is None or ect1 is None or ecn_ce is None:
                    break
            continue

        if frame_type == 0x06:
            crypto_off, i = decode_varint(plain, i)
            crypto_len, i = decode_varint(plain, i)
            if crypto_off is None or crypto_len is None or i + crypto_len > len(plain):
                break
            fragments.append((crypto_off, plain[i : i + crypto_len]))
            i += crypto_len
            continue

        if frame_type == 0x07:
            token_len, i = decode_varint(plain, i)
            if token_len is None or i + token_len > len(plain):
                break
            i += token_len
            continue

        if frame_type in (0x1C, 0x1D):
            error_code, i = decode_varint(plain, i)
            if error_code is None:
                break
            if frame_type == 0x1C:
                frame_type_causing_error, i = decode_varint(plain, i)
                if frame_type_causing_error is None:
                    break
            reason_len, i = decode_varint(plain, i)
            if reason_len is None or i + reason_len > len(plain):
                break
            i += reason_len
            continue

        if 0x08 <= frame_type <= 0x0F:
            has_off = (frame_type & 0x04) != 0
            has_len = (frame_type & 0x02) != 0
            stream_id, i = decode_varint(plain, i)
            if stream_id is None:
                break
            if has_off:
                stream_off, i = decode_varint(plain, i)
                if stream_off is None:
                    break
            if has_len:
                stream_len, i = decode_varint(plain, i)
                if stream_len is None or i + stream_len > len(plain):
                    break
                i += stream_len
            else:
                i = len(plain)
            continue

        break

    return fragments


def merge_crypto_chunks(
    chunks_dict: dict[int, bytes], new_fragments: list[tuple[int, bytes]]
) -> None:
    for off, data in new_fragments:
        if not isinstance(off, int) or off < 0 or not data:
            continue
        existing = chunks_dict.get(off)
        if existing is None or len(data) > len(existing):
            chunks_dict[off] = data


def build_contiguous_crypto_stream(
    chunks_dict: dict[int, bytes], max_bytes: int = 65536
) -> bytes:
    if not chunks_dict:
        return b""

    stream = bytearray()
    expected = 0
    for off in sorted(chunks_dict.keys()):
        data = chunks_dict[off]
        if off > expected:
            break
        if off < expected:
            overlap = expected - off
            if overlap >= len(data):
                continue
            stream.extend(data[overlap:])
            expected += len(data) - overlap
        else:
            stream.extend(data)
            expected += len(data)
        if len(stream) >= max_bytes:
            break

    return bytes(stream)


def parse_tls_clienthello_sni(crypto_stream: bytes) -> str | None:
    if not crypto_stream or len(crypto_stream) < 4:
        return None
    if crypto_stream[0] != 0x01:
        return None

    hs_len = int.from_bytes(crypto_stream[1:4], "big")
    if 4 + hs_len > len(crypto_stream):
        return None

    body = crypto_stream[4 : 4 + hs_len]
    pos = 0

    if pos + 2 > len(body):
        return None
    pos += 2

    if pos + 32 > len(body):
        return None
    pos += 32

    if pos + 1 > len(body):
        return None
    sid_len = body[pos]
    pos += 1
    if pos + sid_len > len(body):
        return None
    pos += sid_len

    if pos + 2 > len(body):
        return None
    cs_len = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    if pos + cs_len > len(body):
        return None
    pos += cs_len

    if pos + 1 > len(body):
        return None
    comp_len = body[pos]
    pos += 1
    if pos + comp_len > len(body):
        return None
    pos += comp_len

    if pos + 2 > len(body):
        return None
    ext_len = int.from_bytes(body[pos : pos + 2], "big")
    pos += 2
    ext_end = pos + ext_len
    if ext_end > len(body):
        return None

    while pos + 4 <= ext_end:
        ext_type = int.from_bytes(body[pos : pos + 2], "big")
        e_len = int.from_bytes(body[pos + 2 : pos + 4], "big")
        pos += 4
        if pos + e_len > ext_end:
            return None
        e_data = body[pos : pos + e_len]
        pos += e_len

        if ext_type != 0x0000:
            continue

        if len(e_data) < 2:
            return None

        list_len = int.from_bytes(e_data[0:2], "big")
        idx = 2
        limit = min(len(e_data), 2 + list_len)
        while idx + 3 <= limit:
            name_type = e_data[idx]
            name_len = int.from_bytes(e_data[idx + 1 : idx + 3], "big")
            idx += 3
            if idx + name_len > limit:
                return None
            if name_type == 0:
                host = sanitize_host(
                    e_data[idx : idx + name_len].decode("ascii", errors="ignore")
                )
                return host
            idx += name_len

    return None


def is_quic_initial_payload(payload: bytes) -> bool:
    if not payload or len(payload) < 6:
        return False
    first_byte = payload[0]
    is_long_header = (first_byte & 0x80) == 0x80
    has_fixed_bit = (first_byte & 0x40) == 0x40
    is_initial_type = (first_byte & 0x30) == 0x00
    return is_long_header and has_fixed_bit and is_initial_type


def update_dns_cache_from_packet(pkt) -> None:
    if DNS not in pkt:
        return

    dns = pkt[DNS]
    if int(getattr(dns, "qr", 0)) != 1:
        return

    qname = None
    if dns.qd and isinstance(dns.qd, DNSQR):
        qname_raw = bytes(dns.qd.qname).decode("utf-8", errors="ignore")
        qname = sanitize_host(qname_raw)

    if not qname:
        return

    app, category = lookup_app_category(qname, SERVICE_RULES)
    if app == "unknown":
        return

    rr = dns.an
    ancount = int(getattr(dns, "ancount", 0))
    now = time.time()
    for _ in range(ancount):
        if rr is None or not isinstance(rr, DNSRR):
            break

        rr_type = int(getattr(rr, "type", 0))
        if rr_type in (1, 28):
            ip_value = str(getattr(rr, "rdata", ""))
            try:
                ipaddress.ip_address(ip_value)
                with dns_cache_lock:
                    dns_cache[ip_value] = {
                        "host": qname,
                        "app": app,
                        "category": category,
                        "updated_at": now,
                    }
            except ValueError:
                pass

        rr = getattr(rr, "payload", None)


def lookup_by_ip_cache(
    ip_addr: str | None, max_age_seconds: float = 300.0
) -> dict | None:
    if not ip_addr:
        return None

    now = time.time()
    with dns_cache_lock:
        item = dns_cache.get(ip_addr)
        if not item:
            return None
        if now - item.get("updated_at", now) > max_age_seconds:
            return None
        return item


def format_ts_jakarta(ts: float) -> str:
    dt_local = datetime.fromtimestamp(ts, tz=timezone.utc).astimezone(JAKARTA_TZ)
    return dt_local.replace(tzinfo=None).isoformat(timespec="microseconds")


def pilih_interface_aktif():
    try:
        iface = conf.route.route("8.8.8.8")[0]
        if iface:
            return iface
    except Exception:
        pass
    return conf.iface


def daftar_interface_kandidat(iface_utama):
    hasil = []
    if iface_utama:
        hasil.append(iface_utama)
    for iface in get_if_list():
        nama = str(iface).lower()
        if "loopback" in nama:
            continue
        if iface not in hasil:
            hasil.append(iface)
    return hasil


def bin_index(value: float, limits: list[int]) -> int:
    for idx, lim in enumerate(limits):
        if value <= lim:
            return idx
    return len(limits)


def ppi_roundtrips(directions_list: list[int]) -> int:
    if len(directions_list) < 2:
        return 0
    roundtrips = 0
    current = directions_list[0]
    for d in directions_list[1:]:
        if d != current:
            roundtrips += 1
            current = d
    return roundtrips


def flow_key_and_direction(src_ip, src_port, dst_ip, dst_port):
    ep1 = (src_ip, src_port)
    ep2 = (dst_ip, dst_port)
    if ep1 <= ep2:
        a, b = ep1, ep2
    else:
        a, b = ep2, ep1
    key = f"{a[0]}:{a[1]} <-> {b[0]}:{b[1]}"
    if (src_ip, src_port) == a and (dst_ip, dst_port) == b:
        direction = "a_to_b"
    elif (src_ip, src_port) == b and (dst_ip, dst_port) == a:
        direction = "b_to_a"
    else:
        direction = "unknown"
    return key, a, b, direction


def init_flow(key, endpoint_a, endpoint_b, first_direction, ts):
    return {
        "flow": key,
        "endpoint_a": endpoint_a,
        "endpoint_b": endpoint_b,
        "first_direction": first_direction,
        "start_time": ts,
        "last_time": ts,
        "bytes_fwd": 0,
        "bytes_rev": 0,
        "packets_fwd": 0,
        "packets_rev": 0,
        "last_ts_fwd": None,
        "last_ts_rev": None,
        "phist_src_sizes": [0] * 8,
        "phist_dst_sizes": [0] * 8,
        "phist_src_ipt": [0] * 8,
        "phist_dst_ipt": [0] * 8,
        "ppi_ipt": [],
        "ppi_directions": [],
        "ppi_sizes": [],
        "last_packet_ts": ts,
        "sni": None,
        "sni_source": None,
        "app": "unknown",
        "category": "unknown",
        "crypto_chunks": {},
    }


def update_ipt_hist(flow_obj: dict, is_forward: bool, ts: float) -> None:
    if is_forward:
        if flow_obj["last_ts_fwd"] is not None:
            delta_ms = (ts - flow_obj["last_ts_fwd"]) * 1000
            idx = bin_index(delta_ms, BINS_LIMITS)
            flow_obj["phist_src_ipt"][idx] += 1
        flow_obj["last_ts_fwd"] = ts
    else:
        if flow_obj["last_ts_rev"] is not None:
            delta_ms = (ts - flow_obj["last_ts_rev"]) * 1000
            idx = bin_index(delta_ms, BINS_LIMITS)
            flow_obj["phist_dst_ipt"][idx] += 1
        flow_obj["last_ts_rev"] = ts


def packet_callback(pkt) -> None:
    update_dns_cache_from_packet(pkt)

    if UDP not in pkt:
        return

    with stats_lock:
        stats["total_udp_all"] += 1

    sport = pkt[UDP].sport
    dport = pkt[UDP].dport
    if sport != 443 and dport != 443:
        return

    with stats_lock:
        stats["total_udp_443"] += 1

    if IP in pkt:
        src_ip, dst_ip = pkt[IP].src, pkt[IP].dst
    elif IPv6 in pkt:
        src_ip, dst_ip = pkt[IPv6].src, pkt[IPv6].dst
    else:
        return

    with stats_lock:
        stats["total_udp_443_ip"] += 1

    ts = float(getattr(pkt, "time", time.time()))
    payload_raw = bytes(pkt[UDP].payload)
    payload_size = len(payload_raw)

    is_initial = is_quic_initial_payload(payload_raw)
    is_client_initial = is_initial and dport == 443
    crypto_fragments = []
    if is_client_initial:
        crypto_fragments = parse_quic_initial_crypto_fragments(
            payload_raw, is_client=True
        )

    try:
        packet_queue.put_nowait(
            (
                ts,
                src_ip,
                dst_ip,
                sport,
                dport,
                payload_size,
                is_initial,
                is_client_initial,
                crypto_fragments,
            )
        )
    except queue.Full:
        with stats_lock:
            stats["dropped_packet_queue"] += 1


def process_packet_worker() -> None:
    while not stop_event.is_set() or not packet_queue.empty():
        try:
            (
                ts,
                src_ip,
                dst_ip,
                sport,
                dport,
                payload_size,
                is_initial,
                is_client_initial,
                crypto_fragments,
            ) = packet_queue.get(timeout=0.5)
        except queue.Empty:
            continue

        key, endpoint_a, endpoint_b, dir_ab = flow_key_and_direction(
            src_ip, sport, dst_ip, dport
        )

        with flows_lock:
            if key not in flows and not is_client_initial:
                with stats_lock:
                    stats["filtered_missing_client_initial"] += 1
                packet_queue.task_done()
                continue

            if key not in flows:
                flows[key] = init_flow(key, endpoint_a, endpoint_b, dir_ab, ts)

            flow_obj = flows[key]

            if flow_obj["sni"] is None and crypto_fragments:
                merge_crypto_chunks(flow_obj["crypto_chunks"], crypto_fragments)
                contiguous_stream = build_contiguous_crypto_stream(
                    flow_obj["crypto_chunks"]
                )
                sni = parse_tls_clienthello_sni(contiguous_stream)
                if sni:
                    flow_obj["sni"] = sni
                    flow_obj["sni_source"] = "quic_initial_tls_client_hello"
                    app, category = lookup_app_category(sni, SERVICE_RULES)
                    flow_obj["app"] = app
                    flow_obj["category"] = category
                    with stats_lock:
                        stats["sni_extracted"] += 1
                        stats["sni_from_quic"] += 1

            if flow_obj["app"] == "unknown":
                server_ip = dst_ip if dport == 443 else src_ip if sport == 443 else None
                cached = lookup_by_ip_cache(server_ip)
                if cached:
                    if not flow_obj["sni"]:
                        flow_obj["sni"] = cached.get("host")
                        flow_obj["sni_source"] = "dns_cache"
                    flow_obj["app"] = cached.get("app", "unknown")
                    flow_obj["category"] = cached.get("category", "unknown")
                    with stats_lock:
                        stats["host_from_dns"] += 1

            is_forward = dir_ab == flow_obj["first_direction"]

            total_packets_so_far = flow_obj["packets_fwd"] + flow_obj["packets_rev"]
            if total_packets_so_far < 30:
                ipt_ms = (
                    (ts - flow_obj["last_packet_ts"]) * 1000
                    if total_packets_so_far > 0
                    else 0
                )
                flow_obj["ppi_ipt"].append(int(round(ipt_ms)))
                flow_obj["ppi_directions"].append(1 if is_forward else -1)
                flow_obj["ppi_sizes"].append(payload_size)

            flow_obj["last_packet_ts"] = ts

            if is_forward:
                flow_obj["bytes_fwd"] += payload_size
                flow_obj["packets_fwd"] += 1
                flow_obj["phist_src_sizes"][bin_index(payload_size, BINS_LIMITS)] += 1
            else:
                flow_obj["bytes_rev"] += payload_size
                flow_obj["packets_rev"] += 1
                flow_obj["phist_dst_sizes"][bin_index(payload_size, BINS_LIMITS)] += 1

            update_ipt_hist(flow_obj, is_forward, ts)
            flow_obj["last_time"] = ts

        packet_queue.task_done()


def build_export_record(flow_obj: dict, flow_endreason: str, export_ts: float) -> dict:
    if flow_obj["first_direction"] == "a_to_b":
        src_ip, src_port = flow_obj["endpoint_a"]
        dst_ip, dst_port = flow_obj["endpoint_b"]
    else:
        src_ip, src_port = flow_obj["endpoint_b"]
        dst_ip, dst_port = flow_obj["endpoint_a"]

    # Use the timestamp of the last observed packet as flow end time.
    # This keeps duration aligned with packet activity rather than timeout wait time.
    end_ts = float(flow_obj.get("last_time", export_ts) or export_ts)
    if end_ts < flow_obj["start_time"]:
        end_ts = float(flow_obj["start_time"])

    duration = max(0.0, end_ts - flow_obj["start_time"])
    ppi_len = len(flow_obj["ppi_sizes"])
    # CESNET-QUIC22 defines PPI_DURATION as duration of the packet metadata sequence.
    ppi_duration = round(sum(flow_obj["ppi_ipt"]) / 1000.0, 6) if ppi_len > 0 else 0.0

    return {
        "flow": flow_obj["flow"],
        "sni": flow_obj.get("sni"),
        "sni_source": flow_obj.get("sni_source"),
        "app": flow_obj.get("app", "unknown"),
        "category": flow_obj.get("category", "unknown"),
        "service_provider": SERVICE_PROVIDER_BY_APP.get(
            flow_obj.get("app", "unknown"), ""
        ),
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "time_first": format_ts_jakarta(flow_obj["start_time"]),
        "time_last": format_ts_jakarta(end_ts),
        "duration": round(duration, 6),
        "bytes": flow_obj["bytes_fwd"],
        "bytes_rev": flow_obj["bytes_rev"],
        "packets": flow_obj["packets_fwd"],
        "packets_rev": flow_obj["packets_rev"],
        "ppi_len": ppi_len,
        "ppi_duration": ppi_duration,
        "ppi_roundtrips": ppi_roundtrips(flow_obj["ppi_directions"]),
        "phist_src_sizes": flow_obj["phist_src_sizes"],
        "phist_dst_sizes": flow_obj["phist_dst_sizes"],
        "phist_src_ipt": flow_obj["phist_src_ipt"],
        "phist_dst_ipt": flow_obj["phist_dst_ipt"],
        "flow_endreason": flow_endreason,
        "ppi_ipt": flow_obj["ppi_ipt"],
        "ppi_directions": flow_obj["ppi_directions"],
        "ppi_sizes": flow_obj["ppi_sizes"],
    }


def finalize_flow(
    flow_key: str, flow_obj: dict, flow_endreason: str, export_ts: float
) -> None:
    if flow_obj["packets_fwd"] == 0 or flow_obj["packets_rev"] == 0:
        with stats_lock:
            stats["filtered_unidirectional"] += 1
        return

    record = build_export_record(flow_obj, flow_endreason, export_ts)
    try:
        export_queue.put_nowait(record)
    except queue.Full:
        with stats_lock:
            stats["forced_end_other"] += 1


def timeout_monitor_worker(config: RuntimeConfig) -> None:
    while not stop_event.is_set():
        now = time.time()
        to_finalize = []

        with flows_lock:
            for flow_key, flow_obj in list(flows.items()):
                idle_age = now - flow_obj["last_time"]
                active_age = now - flow_obj["start_time"]
                if idle_age >= config.idle_timeout:
                    to_finalize.append((flow_key, flow_obj, FLOW_ENDREASON_IDLE, now))
                    del flows[flow_key]
                elif active_age >= config.active_timeout:
                    to_finalize.append((flow_key, flow_obj, FLOW_ENDREASON_ACTIVE, now))
                    del flows[flow_key]

        for flow_key, flow_obj, reason, ts in to_finalize:
            finalize_flow(flow_key, flow_obj, reason, ts)

        time.sleep(1.0)


def export_worker(
    raw_output_path: Path, pred_output_path: Path, predictor: FlowPredictor
) -> None:
    with raw_output_path.open("a", encoding="utf-8") as raw_file, pred_output_path.open(
        "a", encoding="utf-8"
    ) as pred_file:
        while not stop_event.is_set() or not export_queue.empty():
            try:
                record = export_queue.get(timeout=0.5)
            except queue.Empty:
                continue

            raw_file.write(json.dumps(record, ensure_ascii=True) + "\n")
            raw_file.flush()

            with stats_lock:
                stats["exported_flows"] += 1

            if predictor.enabled:
                try:
                    rule_category = (
                        str(record.get("category", "unknown")).strip().lower()
                    )
                    if rule_category in SKIP_PREDICTION_RULE_CATEGORIES:
                        with stats_lock:
                            stats["prediction_skipped_rule_category"] += 1
                        export_queue.task_done()
                        continue

                    pred = predictor.predict_flow(record)
                    if pred is not None:
                        pred_record = {
                            "time_predicted": datetime.now().isoformat(
                                timespec="seconds"
                            ),
                            "flow": record.get("flow"),
                            "src_ip": record.get("src_ip"),
                            "dst_ip": record.get("dst_ip"),
                            "sni": record.get("sni"),
                            "service_provider": record.get("service_provider", ""),
                            "rule_category": record.get("category", "unknown"),
                            "predicted_label": pred.predicted_label,
                            "predicted_category": pred.predicted_category,
                            "confidence": round(pred.confidence, 6),
                            "flow_endreason": record.get("flow_endreason"),
                        }
                        pred_file.write(
                            json.dumps(pred_record, ensure_ascii=True) + "\n"
                        )
                        pred_file.flush()
                        with stats_lock:
                            stats["exported_predictions"] += 1
                except Exception:
                    with stats_lock:
                        stats["prediction_failed"] += 1

            export_queue.task_done()


def flush_open_flows(flow_endreason: str) -> None:
    now = time.time()
    to_finalize = []
    with flows_lock:
        for flow_key, flow_obj in list(flows.items()):
            to_finalize.append((flow_key, flow_obj, flow_endreason, now))
            del flows[flow_key]

    for flow_key, flow_obj, reason, ts in to_finalize:
        finalize_flow(flow_key, flow_obj, reason, ts)


def start_sniffers():
    iface_aktif = pilih_interface_aktif()
    interfaces = daftar_interface_kandidat(iface_aktif)

    print(f"Interface utama: {iface_aktif}")
    print(f"Jumlah interface kandidat: {len(interfaces)}")

    sniffers = []
    for iface in interfaces:
        try:
            sniffer = AsyncSniffer(
                iface=iface, filter="udp", prn=packet_callback, store=False
            )
            sniffer.start()
            sniffers.append(sniffer)
        except Exception:
            continue

    if not sniffers:
        print("Fallback: tidak ada iface spesifik yang bisa dibuka, mencoba mode umum.")
        sniffer = AsyncSniffer(filter="udp", prn=packet_callback, store=False)
        sniffer.start()
        sniffers.append(sniffer)

    return sniffers


def stop_sniffers(sniffers) -> None:
    for sniffer in sniffers:
        try:
            sniffer.stop()
        except Exception:
            continue


def print_runtime_stats() -> None:
    with stats_lock, flows_lock:
        print("--- Runtime Stats ---")
        print(f"Open flows: {len(flows)}")
        print(f"UDP all: {stats['total_udp_all']}")
        print(f"UDP:443: {stats['total_udp_443']}")
        print(f"UDP:443 + IP: {stats['total_udp_443_ip']}")
        print(f"Exported flows: {stats['exported_flows']}")
        print(f"Exported predictions: {stats['exported_predictions']}")
        print(
            "Prediction skipped (rule category default/unknown): "
            f"{stats['prediction_skipped_rule_category']}"
        )
        print(f"Prediction failed: {stats['prediction_failed']}")
        print(f"Filtered unidirectional flows: {stats['filtered_unidirectional']}")
        print(
            "Filtered missing client initial: "
            f"{stats['filtered_missing_client_initial']}"
        )
        print(f"Dropped packet queue: {stats['dropped_packet_queue']}")
        print(f"SNI extracted: {stats['sni_extracted']}")
        print(f"SNI from QUIC decrypt: {stats['sni_from_quic']}")
        print(f"Host from DNS cache: {stats['host_from_dns']}")
        print("---------------------")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Integrated QUIC capture + realtime prediction"
    )
    parser.add_argument("--idle-timeout", type=float, default=30.0)
    parser.add_argument("--active-timeout", type=float, default=300.0)
    parser.add_argument("--output-raw", type=str, default="")
    parser.add_argument("--output-pred", type=str, default="")
    return parser.parse_args()


def main() -> None:
    global SERVICE_RULES, SERVICE_PROVIDER_BY_APP

    args = parse_args()
    base_dir = Path(__file__).resolve().parent
    output_dir = base_dir / "output"
    output_dir.mkdir(parents=True, exist_ok=True)

    output_raw = (
        Path(args.output_raw)
        if args.output_raw
        else output_dir / "capture_quic_flows.jsonl"
    )
    output_pred = (
        Path(args.output_pred) if args.output_pred else output_dir / "predictions.jsonl"
    )

    config = RuntimeConfig(
        idle_timeout=max(1.0, float(args.idle_timeout)),
        active_timeout=max(1.0, float(args.active_timeout)),
        output_raw=output_raw,
        output_pred=output_pred,
    )

    servicemap_path = base_dir / "data" / "servicemap.csv"
    SERVICE_RULES, SERVICE_PROVIDER_BY_APP = load_service_rules(servicemap_path)

    predictor = FlowPredictor(base_dir=base_dir)

    print("Mulai live capture QUIC paralel (UDP:443). Tekan Ctrl+C untuk berhenti.")
    print(
        "Ketentuan aktif: PPI maksimum 30 paket, flow statistik full-duration, "
        f"idle timeout {config.idle_timeout}s, active timeout {config.active_timeout}s."
    )
    print(f"Output raw flow: {config.output_raw}")
    print(f"Output predictions: {config.output_pred}")
    print(f"Jumlah rule servicemap: {len(SERVICE_RULES)}")
    print(f"Cryptography available (QUIC Initial decrypt): {CRYPTO_AVAILABLE}")
    if not CRYPTO_AVAILABLE:
        print(
            "Peringatan: modul cryptography tidak tersedia, SNI dari QUIC Initial mungkin tidak diekstrak."
        )

    if predictor.enabled:
        print("Predictor status: ENABLED")
    else:
        print(f"Predictor status: DISABLED ({predictor.error_message})")

    packet_thread = threading.Thread(target=process_packet_worker, name="packet-worker")
    timeout_thread = threading.Thread(
        target=timeout_monitor_worker, args=(config,), name="timeout-worker"
    )
    exporter_thread = threading.Thread(
        target=export_worker,
        args=(config.output_raw, config.output_pred, predictor),
        name="export-worker",
    )

    packet_thread.start()
    timeout_thread.start()
    exporter_thread.start()

    sniffers = start_sniffers()

    try:
        while True:
            time.sleep(5)
            print_runtime_stats()
    except KeyboardInterrupt:
        print("\nStop diminta user. Menutup capture...")
    finally:
        stop_sniffers(sniffers)
        flush_open_flows(FLOW_ENDREASON_OTHER)
        stop_event.set()

        packet_thread.join(timeout=10)
        timeout_thread.join(timeout=10)
        exporter_thread.join(timeout=10)

        print_runtime_stats()
        print("Selesai. Data raw flow dan prediksi tersimpan.")


if __name__ == "__main__":
    main()
