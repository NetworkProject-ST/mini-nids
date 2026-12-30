import argparse
import json
from pathlib import Path

from detectors.arp_spoofing import ArpSpoofingDetector
from detectors.dns_spoofing import DnsSpoofingDetector
from detectors.port_scan import PortScanDetector
from detectors.syn_flood import SynFloodDetector
from parser.headers import ETH_HDR
from parser.l3_l4 import IPV4_HDR, TCP_HDR, UDP_HDR, parse_arp, parse_dns
from test_arp import iter_packets


def analyze_pcap(path: Path) -> dict:
    arp_det = ArpSpoofingDetector()
    dns_det = DnsSpoofingDetector()
    ps_det = PortScanDetector()
    sf_det = SynFloodDetector()

    counts = {"packets": 0, "arp": 0, "dns_resp": 0, "tcp": 0}

    for ts, pkt in iter_packets(str(path)):
        counts["packets"] += 1
        if len(pkt) < ETH_HDR.size:
            continue
        eth_src, _, eth_type = ETH_HDR.unpack_from(pkt, 0)

        if eth_type == 0x0806:
            counts["arp"] += 1
            arp = parse_arp(pkt[ETH_HDR.size :])
            if arp:
                mac_str = ":".join(f"{b:02x}" for b in eth_src)
                arp_det.observe(arp, eth_src_mac=mac_str, ts=ts)
            continue

        if eth_type != 0x0800 or len(pkt) < ETH_HDR.size + IPV4_HDR.size:
            continue

        ip_off = ETH_HDR.size
        ihl = (pkt[ip_off] & 0x0F) * 4
        if ihl < 20 or len(pkt) < ip_off + ihl:
            continue

        proto = pkt[ip_off + 9]
        src_ip = ".".join(str(b) for b in pkt[ip_off + 12 : ip_off + 16])
        dst_ip = ".".join(str(b) for b in pkt[ip_off + 16 : ip_off + 20])
        l4_off = ip_off + ihl

        if proto == 6 and len(pkt) >= l4_off + TCP_HDR.size:
            counts["tcp"] += 1
            _, dst_port, _, _, _, _, tcp_flags, _, _ = TCP_HDR.unpack_from(pkt, l4_off)
            tcp_flags &= 0x3F
            ps_det.observe(src_ip, dst_ip, dst_port, tcp_flags, ts)
            sf_det.observe(src_ip, dst_ip, tcp_flags, ts)
        elif proto == 17 and len(pkt) >= l4_off + UDP_HDR.size:
            sport, dport, _, _ = UDP_HDR.unpack_from(pkt, l4_off)
            if sport == 53 or dport == 53:
                dns = parse_dns(pkt[l4_off + UDP_HDR.size :])
                if dns and getattr(dns, "is_response", False):
                    counts["dns_resp"] += 1
                    dns_det.observe(dns, src_ip=src_ip, dst_ip=dst_ip, ts=ts)

    alerts = [a.to_dict() for a in (arp_det.alerts + dns_det.alerts + ps_det.alerts + sf_det.alerts)]
    by_detector = {}
    for a in alerts:
        by_detector[a["detector"]] = by_detector.get(a["detector"], 0) + 1

    return {
        "file": path.name,
        "counts": counts,
        "total_alerts": len(alerts),
        "alerts_by_detector": by_detector,
        "sample_alerts": alerts[:5],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Mini-NIDS batch analyzer")
    parser.add_argument("--pcaps-dir", default="pcaps")
    parser.add_argument("--out", default="outputs/report.json")
    args = parser.parse_args()

    pcap_files = sorted(
        p for p in Path(args.pcaps_dir).iterdir() if p.suffix.lower() in (".pcap", ".pcapng")
    )
    results = [analyze_pcap(p) for p in pcap_files]

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding="utf-8")

    for r in results:
        print(f"{r['file']:25s} | alerts={r['total_alerts']:5d} | {r['alerts_by_detector']}")
    print(f"Saved report to {out_path}")


if __name__ == "__main__":
    main()
