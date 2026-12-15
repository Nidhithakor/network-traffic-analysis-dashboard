"""Generates a synthetic PCAP file for testing network traffic analysis and anomaly rules."""

from pathlib import Path
from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, Raw, wrpcap


def build_synthetic_pcap(output_path: Path) -> None:
    packets = []
    base_time = 1735689600.0  # Fixed UTC timestamp: 2025-01-01 00:00:00 UTC

    # 1. Normal DNS query & response
    dns_req = (
        Ether()
        / IP(src="192.168.1.10", dst="8.8.8.8")
        / UDP(sport=51234, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.com"))
    )
    dns_req.time = base_time + 1.0
    packets.append(dns_req)

    # 2. Normal HTTP GET request (TCP port 80)
    http_req = (
        Ether()
        / IP(src="192.168.1.10", dst="93.184.216.34")
        / TCP(sport=54321, dport=80, flags="PA")
        / Raw(load=b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")
    )
    http_req.time = base_time + 2.0
    packets.append(http_req)

    # 3. Normal ICMP Echo Request/Reply
    for i in range(4):
        ping = (
            Ether()
            / IP(src="192.168.1.12", dst="192.168.1.1")
            / ICMP(type=8, code=0)
        )
        ping.time = base_time + 5.0 + i
        packets.append(ping)

    # 4. Anomaly A: Repeated SYN connection attempts across multiple ports (Scan pattern)
    for idx, port in enumerate(range(20, 45)):
        syn_pkt = (
            Ether()
            / IP(src="192.168.1.50", dst="10.0.0.15")
            / TCP(sport=40000 + idx, dport=port, flags="S")
        )
        syn_pkt.time = base_time + 10.0 + (idx * 0.05)
        packets.append(syn_pkt)

    # 5. Anomaly B: Traffic on unexpected / high-risk non-standard ports (e.g., 4444)
    for i in range(6):
        odd_port_pkt = (
            Ether()
            / IP(src="10.0.0.15", dst="198.51.100.42")
            / TCP(sport=49152, dport=4444, flags="PA")
            / Raw(load=b"heartbeat_payload")
        )
        odd_port_pkt.time = base_time + 20.0 + i
        packets.append(odd_port_pkt)

    # 6. Anomaly C: Traffic spike / high volume burst within a 1-second window
    for i in range(120):
        burst_pkt = (
            Ether()
            / IP(src="192.168.1.99", dst="10.0.0.20")
            / UDP(sport=60000, dport=9000)
            / Raw(load=b"X" * 512)
        )
        burst_pkt.time = base_time + 30.0 + (i * 0.005)
        packets.append(burst_pkt)

    output_path.parent.mkdir(parents=True, exist_ok=True)
    wrpcap(str(output_path), packets)
    print(f"Wrote {len(packets)} synthetic packets to {output_path}")


if __name__ == "__main__":
    build_synthetic_pcap(Path("sample_data/synthetic_capture.pcap"))