"""Unit tests for packet summary stats, filtering, and deterministic anomaly rules."""

from pathlib import Path
import pytest
from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

from app.analyzer import (
    CaptureParseError,
    analyze_dataframe,
    analyze_pcap_file,
    filter_dataframe,
    load_packets_dataframe,
)


def _write_pcap(path: Path, packets: list) -> Path:
    wrpcap(str(path), packets)
    return path


def test_protocol_counts_and_conversations(tmp_path: Path) -> None:
    base = 1735689600.0
    pkts = []

    p1 = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=12345, dport=80, flags="PA") / Raw(load=b"GET / HTTP/1.1\r\n")
    p1.time = base + 1.0
    pkts.append(p1)

    p2 = Ether() / IP(src="10.0.0.1", dst="8.8.8.8") / UDP(sport=50000, dport=53) / DNS(rd=1, qd=DNSQR(qname="test.local"))
    p2.time = base + 2.0
    pkts.append(p2)

    p3 = Ether() / IP(src="10.0.0.2", dst="10.0.0.1") / ICMP(type=8, code=0)
    p3.time = base + 3.0
    pkts.append(p3)

    pcap_file = _write_pcap(tmp_path / "basic.pcap", pkts)
    report = analyze_pcap_file(pcap_file)

    assert report["summary"]["total_packets"] == 3
    assert report["summary"]["duration_seconds"] == 2.0
    assert report["summary"]["unique_ips"] == 3

    proto_map = {row["protocol"]: row for row in report["protocols"]}
    assert proto_map["HTTP"]["packets"] == 1
    assert proto_map["DNS"]["packets"] == 1
    assert proto_map["ICMP"]["packets"] == 1
    assert pytest.approx(proto_map["HTTP"]["packet_percentage"], rel=1e-2) == 33.33

    conversations = {(c["src_ip"], c["dst_ip"]): c for c in report["conversations"]}
    assert ("10.0.0.1", "10.0.0.2") in conversations
    assert conversations[("10.0.0.1", "10.0.0.2")]["packets"] == 1


def test_filters_by_protocol_ip_port_and_time(tmp_path: Path) -> None:
    base = 1735689600.0
    pkts = []

    for i in range(5):
        p = Ether() / IP(src="192.168.1.10", dst="192.168.1.20") / TCP(sport=40000 + i, dport=443, flags="A")
        p.time = base + i * 10.0
        pkts.append(p)

    pcap_file = _write_pcap(tmp_path / "filter_test.pcap", pkts)
    df = load_packets_dataframe(pcap_file)

    by_port = filter_dataframe(df, port=443)
    assert len(by_port) == 5

    by_time = filter_dataframe(df, start_time=base + 15.0, end_time=base + 35.0)
    assert len(by_time) == 2
    assert list(by_time["timestamp"]) == [base + 20.0, base + 30.0]

    by_ip_proto = filter_dataframe(df, protocol="TCP", ip="192.168.1.20")
    assert len(by_ip_proto) == 5


def test_anomaly_rules_trigger_on_synthetic_patterns() -> None:
    base = 1735689600.0
    pkts = []

    # Baseline low traffic across several seconds so median pkt/s is low
    for sec in range(5):
        for j in range(2):
            p = Ether() / IP(src="10.1.1.1", dst="10.1.1.2") / TCP(sport=30000 + j, dport=443, flags="A")
            p.time = base + sec + (j * 0.2)
            pkts.append(p)

    # Repeated SYN attempts from 10.1.1.50 to 10.1.1.99 across 12 ports
    for idx, port in enumerate(range(100, 112)):
        syn = Ether() / IP(src="10.1.1.50", dst="10.1.1.99") / TCP(sport=41000 + idx, dport=port, flags="S")
        syn.time = base + 6.0 + idx * 0.01
        pkts.append(syn)

    # Unexpected port (4444)
    odd = Ether() / IP(src="10.1.1.99", dst="10.1.1.200") / TCP(sport=45000, dport=4444, flags="PA") / Raw(load=b"cmd")
    odd.time = base + 7.0
    pkts.append(odd)

    # High volume burst + traffic spike in second 8 (60 large UDP packets)
    for k in range(60):
        burst = Ether() / IP(src="10.1.1.88", dst="10.1.1.2") / UDP(sport=52000, dport=9001) / Raw(load=b"A" * 600)
        burst.time = base + 8.0 + k * 0.005
        pkts.append(burst)

    df = load_packets_dataframe_from_list(pkts) if False else None  # helper below
    assert df is None

    # Write temporarily to reuse load_packets_dataframe cleanly
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as tf:
        temp_path = Path(tf.name)
    try:
        wrpcap(str(temp_path), pkts)
        loaded = load_packets_dataframe(temp_path)
        report = analyze_dataframe(loaded)
    finally:
        if temp_path.exists():
            temp_path.unlink()

    rule_ids = {item["rule_id"] for item in report["anomalies"]}
    assert "RULE_TRAFFIC_SPIKE" in rule_ids
    assert "RULE_REPEATED_SYN" in rule_ids
    assert "RULE_UNEXPECTED_PORTS" in rule_ids
    assert "RULE_HIGH_VOLUME_SOURCE" in rule_ids
    for item in report["anomalies"]:
        assert item["disclaimer"] == "Observation for investigation only; not proof of an attack."


def test_malformed_file_raises_capture_parse_error(tmp_path: Path) -> None:
    bad_file = tmp_path / "corrupt.pcap"
    bad_file.write_bytes(b"not a valid pcap file content")

    with pytest.raises(CaptureParseError):
        load_packets_dataframe(bad_file)