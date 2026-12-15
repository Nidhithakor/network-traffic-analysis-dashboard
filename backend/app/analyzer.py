"""Core PCAP/PCAPNG traffic analyzer and deterministic anomaly observation engine."""

from __future__ import annotations

from dataclasses import dataclass, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd
from scapy.all import DNS, ICMP, IP, TCP, UDP, Raw, rdpcap


STANDARD_PORTS = {20, 21, 22, 23, 25, 53, 80, 110, 123, 143, 443, 465, 587, 993, 995, 3389}


class CaptureParseError(Exception):
    """Raised when a capture file cannot be parsed or contains no usable packets."""


@dataclass
class AnomalyObservation:
    rule_id: str
    category: str
    severity: str
    title: str
    explanation: str
    evidence: dict[str, Any]
    disclaimer: str = "Observation for investigation only; not proof of an attack."


def _classify_protocol(pkt: Any) -> str:
    """Classify packet into DNS, HTTP, ICMP, TCP, UDP, or OTHER."""
    if pkt.haslayer(DNS):
        return "DNS"
    if pkt.haslayer(TCP) and pkt.haslayer(Raw):
        payload = bytes(pkt[Raw].load)
        http_prefixes = (b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"HTTP/")
        if payload.startswith(http_prefixes):
            return "HTTP"
    if pkt.haslayer(ICMP):
        return "ICMP"
    if pkt.haslayer(TCP):
        return "TCP"
    if pkt.haslayer(UDP):
        return "UDP"
    return "OTHER"


def _extract_ports(pkt: Any) -> tuple[int | None, int | None, str]:
    """Return (src_port, dst_port, tcp_flags)."""
    if pkt.haslayer(TCP):
        tcp_layer = pkt[TCP]
        return int(tcp_layer.sport), int(tcp_layer.dport), str(tcp_layer.flags)
    if pkt.haslayer(UDP):
        udp_layer = pkt[UDP]
        return int(udp_layer.sport), int(udp_layer.dport), ""
    return None, None, ""


def _format_utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


def load_packets_dataframe(pcap_path: str | Path) -> pd.DataFrame:
    """Load a PCAP/PCAPNG file with Scapy and return a normalized Pandas DataFrame."""
    path = Path(pcap_path)
    if not path.exists() or not path.is_file():
        raise CaptureParseError(f"Capture file not found: {path}")

    try:
        packets = rdpcap(str(path))
    except Exception as exc:
        raise CaptureParseError(f"Unable to parse capture file as PCAP/PCAPNG: {exc}") from exc

    if len(packets) == 0:
        raise CaptureParseError("Capture file contains zero packets.")

    rows: list[dict[str, Any]] = []
    for idx, pkt in enumerate(packets):
        ts = float(getattr(pkt, "time", 0.0) or 0.0)
        length = int(len(pkt))
        protocol = _classify_protocol(pkt)
        src_port, dst_port, tcp_flags = _extract_ports(pkt)

        if pkt.haslayer(IP):
            src_ip = str(pkt[IP].src)
            dst_ip = str(pkt[IP].dst)
        else:
            src_ip = "non-ip"
            dst_ip = "non-ip"

        rows.append(
            {
                "packet_index": idx,
                "timestamp": ts,
                "timestamp_utc": _format_utc(ts),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_port": src_port,
                "dst_port": dst_port,
                "protocol": protocol,
                "tcp_flags": tcp_flags,
                "bytes": length,
            }
        )

    df = pd.DataFrame(rows)
    df = df.sort_values("timestamp", kind="mergesort").reset_index(drop=True)
    return df


def filter_dataframe(
    df: pd.DataFrame,
    protocol: str | None = None,
    ip: str | None = None,
    port: int | None = None,
    start_time: float | None = None,
    end_time: float | None = None,
) -> pd.DataFrame:
    """Filter packet rows by protocol, IP address (source or destination), port, or time range."""
    filtered = df.copy()

    if protocol and protocol.upper() != "ALL":
        target_proto = protocol.upper()
        filtered = filtered[filtered["protocol"].str.upper() == target_proto]

    if ip:
        ip_query = ip.strip()
        filtered = filtered[(filtered["src_ip"] == ip_query) | (filtered["dst_ip"] == ip_query)]

    if port is not None:
        filtered = filtered[(filtered["src_port"] == port) | (filtered["dst_port"] == port)]

    if start_time is not None:
        filtered = filtered[filtered["timestamp"] >= float(start_time)]

    if end_time is not None:
        filtered = filtered[filtered["timestamp"] <= float(end_time)]

    return filtered.reset_index(drop=True)


def detect_anomalies(df: pd.DataFrame) -> list[dict[str, Any]]:
    """Run deterministic, explainable rules and return observations for investigation."""
    if df.empty:
        return []

    observations: list[AnomalyObservation] = []
    total_packets = int(len(df))
    total_bytes = int(df["bytes"].sum())

    # 1. Traffic spike detection (1-second buckets)
    working = df.copy()
    working["sec_bucket"] = working["timestamp"].astype(int)
    bucket_counts = working.groupby("sec_bucket").size()
    if len(bucket_counts) >= 2:
        median_pps = float(bucket_counts.median())
        max_sec = int(bucket_counts.idxmax())
        max_pps = int(bucket_counts.max())
        spike_threshold = max(25.0, median_pps * 3.0)
        if max_pps > spike_threshold:
            observations.append(
                AnomalyObservation(
                    rule_id="RULE_TRAFFIC_SPIKE",
                    category="Traffic Spike",
                    severity="Medium",
                    title=f"Traffic spike of {max_pps} packets in 1 second",
                    explanation=(
                        f"During UTC second {max_sec} ({_format_utc(max_sec)}), packet rate reached "
                        f"{max_pps} pkt/s compared to a capture median of {median_pps:.1f} pkt/s "
                        f"(threshold: greater than {spike_threshold:.1f} pkt/s)."
                    ),
                    evidence={
                        "second_utc": _format_utc(max_sec),
                        "packets_in_second": max_pps,
                        "median_packets_per_second": round(median_pps, 2),
                        "threshold_packets_per_second": round(spike_threshold, 2),
                    },
                )
            )

    # 2. Repeated connection attempts (TCP SYN without ACK)
    syn_df = df[
        (df["protocol"] == "TCP")
        & df["tcp_flags"].str.contains("S", na=False)
        & (~df["tcp_flags"].str.contains("A", na=False))
    ]
    if not syn_df.empty:
        syn_groups = syn_df.groupby(["src_ip", "dst_ip"])
        for (src_ip, dst_ip), grp in syn_groups:
            syn_count = int(len(grp))
            unique_dst_ports = sorted({int(p) for p in grp["dst_port"].dropna()})
            if syn_count >= 10 or len(unique_dst_ports) >= 8:
                observations.append(
                    AnomalyObservation(
                        rule_id="RULE_REPEATED_SYN",
                        category="Repeated Connection Attempts",
                        severity="Medium",
                        title=f"Repeated TCP SYN attempts from {src_ip} to {dst_ip}",
                        explanation=(
                            f"Source {src_ip} sent {syn_count} SYN packets (without ACK) to {dst_ip} "
                            f"across {len(unique_dst_ports)} distinct destination ports "
                            f"(thresholds: at least 10 SYN packets or at least 8 distinct ports)."
                        ),
                        evidence={
                            "src_ip": src_ip,
                            "dst_ip": dst_ip,
                            "syn_packet_count": syn_count,
                            "distinct_dst_ports_count": len(unique_dst_ports),
                            "sample_dst_ports": unique_dst_ports[:15],
                        },
                    )
                )

    # 3. Unexpected / non-standard ports
    non_standard_rows = df[
        ((df["dst_port"].notna()) & (~df["dst_port"].isin(STANDARD_PORTS)) & (df["dst_port"] < 49152))
        | ((df["src_port"].notna()) & (~df["src_port"].isin(STANDARD_PORTS)) & (df["src_port"] < 49152))
    ]
    if not non_standard_rows.empty:
        uncommon_ports = sorted(
            {
                int(p)
                for p in pd.concat([non_standard_rows["src_port"], non_standard_rows["dst_port"]]).dropna()
                if int(p) not in STANDARD_PORTS and int(p) < 49152
            }
        )
        if uncommon_ports:
            sample_pairs = (
                non_standard_rows.groupby(["src_ip", "dst_ip", "src_port", "dst_port"])
                .size()
                .reset_index(name="packets")
                .sort_values("packets", ascending=False)
                .head(10)
                .to_dict(orient="records")
            )
            observations.append(
                AnomalyObservation(
                    rule_id="RULE_UNEXPECTED_PORTS",
                    category="Unexpected Ports",
                    severity="Low",
                    title=f"Traffic observed on non-standard ports: {', '.join(map(str, uncommon_ports[:8]))}",
                    explanation=(
                        f"Found {int(len(non_standard_rows))} packets involving ports outside common "
                        f"well-known/registered services below port 49152 ({uncommon_ports[:12]}). "
                        "Verify whether these match approved custom or lab services."
                    ),
                    evidence={
                        "unexpected_ports": uncommon_ports,
                        "matching_packets": int(len(non_standard_rows)),
                        "top_flows": sample_pairs,
                    },
                )
            )

    # 4. High communication volume by source IP or IP pair
    if total_bytes > 0 and total_packets >= 20:
        src_bytes = df.groupby("src_ip")["bytes"].sum()
        for src_ip, byte_total in src_bytes.items():
            share = float(byte_total) / float(total_bytes)
            pkt_count = int((df["src_ip"] == src_ip).sum())
            if share >= 0.40 and int(byte_total) >= 10_000:
                observations.append(
                    AnomalyObservation(
                        rule_id="RULE_HIGH_VOLUME_SOURCE",
                        category="High Communication Volume",
                        severity="Low",
                        title=f"High byte share ({share * 100:.1f}%) from {src_ip}",
                        explanation=(
                            f"Source {src_ip} generated {int(byte_total):,} bytes across {pkt_count} packets, "
                            f"representing {share * 100:.1f}% of capture byte volume (threshold: at least 40% share "
                            "and at least 10,000 bytes)."
                        ),
                        evidence={
                            "src_ip": src_ip,
                            "bytes": int(byte_total),
                            "packets": pkt_count,
                            "byte_share_percent": round(share * 100, 2),
                        },
                    )
                )

    return [asdict(obs) for obs in observations]


def analyze_dataframe(df: pd.DataFrame) -> dict[str, Any]:
    """Build summary statistics, protocol breakdown, IP conversations, and anomaly observations."""
    if df.empty:
        return {
            "summary": {
                "total_packets": 0,
                "total_bytes": 0,
                "start_timestamp": None,
                "end_timestamp": None,
                "start_utc": None,
                "end_utc": None,
                "duration_seconds": 0.0,
                "unique_ips": 0,
            },
            "protocols": [],
            "conversations": [],
            "anomalies": [],
            "packets": [],
        }

    total_packets = int(len(df))
    total_bytes = int(df["bytes"].sum())
    start_ts = float(df["timestamp"].min())
    end_ts = float(df["timestamp"].max())
    duration_seconds = round(max(0.0, end_ts - start_ts), 3)

    ips_series = pd.concat([df["src_ip"], df["dst_ip"]])
    non_ip_count = int((ips_series == "non-ip").sum())
    unique_ips = int(ips_series[ips_series != "non-ip"].nunique())

    proto_counts = df.groupby("protocol").agg(packets=("bytes", "count"), bytes=("bytes", "sum")).reset_index()
    proto_counts["packet_percentage"] = (proto_counts["packets"] / total_packets * 100.0).round(2)
    proto_counts["byte_percentage"] = (
        (proto_counts["bytes"] / total_bytes * 100.0).round(2) if total_bytes > 0 else 0.0
    )
    proto_counts = proto_counts.sort_values("packets", ascending=False)

    conv_rows: list[dict[str, Any]] = []
    for (src_ip, dst_ip), grp in df.groupby(["src_ip", "dst_ip"]):
        protocols_seen = sorted(grp["protocol"].unique().tolist())
        dst_ports_seen = sorted({int(p) for p in grp["dst_port"].dropna().unique().tolist()})
        conv_rows.append(
            {
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "packets": int(len(grp)),
                "bytes": int(grp["bytes"].sum()),
                "protocols": protocols_seen,
                "dst_ports": dst_ports_seen[:25],
            }
        )
    conv_rows.sort(key=lambda item: item["bytes"], reverse=True)

    anomalies = detect_anomalies(df)

    return {
        "summary": {
            "total_packets": total_packets,
            "total_bytes": total_bytes,
            "start_timestamp": start_ts,
            "end_timestamp": end_ts,
            "start_utc": _format_utc(start_ts),
            "end_utc": _format_utc(end_ts),
            "duration_seconds": duration_seconds,
            "unique_ips": unique_ips,
            "non_ip_packets": non_ip_count,
        },
        "protocols": proto_counts.to_dict(orient="records"),
        "conversations": conv_rows,
        "anomalies": anomalies,
        "packets": df.to_dict(orient="records"),
    }


def analyze_pcap_file(
    pcap_path: str | Path,
    protocol: str | None = None,
    ip: str | None = None,
    port: int | None = None,
    start_time: float | None = None,
    end_time: float | None = None,
) -> dict[str, Any]:
    """Load a capture file, optionally filter packets, and return the full analysis report."""
    df = load_packets_dataframe(pcap_path)
    filtered_df = filter_dataframe(
        df,
        protocol=protocol,
        ip=ip,
        port=port,
        start_time=start_time,
        end_time=end_time,
    )
    report = analyze_dataframe(filtered_df)
    report["filters_applied"] = {
        "protocol": protocol,
        "ip": ip,
        "port": port,
        "start_time": start_time,
        "end_time": end_time,
    }
    return report