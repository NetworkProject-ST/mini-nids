from parser.headers import ETH_HDR
from parser.l3_l4 import IPV4_HDR, UDP_HDR, parse_dns
from detectors.dns_spoofing import DnsSpoofingDetector
from test_arp import iter_packets


def run_dns(path: str) -> None:
    det = DnsSpoofingDetector()
    dns_resp = 0
    for ts, pkt in iter_packets(path):
        if len(pkt) < ETH_HDR.size + IPV4_HDR.size + UDP_HDR.size:
            continue
        _, _, eth_type = ETH_HDR.unpack_from(pkt, 0)
        if eth_type != 0x0800:
            continue
        ip_off = ETH_HDR.size
        ihl = (pkt[ip_off] & 0x0F) * 4
        if ihl < 20 or len(pkt) < ip_off + ihl + UDP_HDR.size:
            continue
        proto = pkt[ip_off + 9]
        if proto != 17:
            continue
        src_ip = ".".join(str(b) for b in pkt[ip_off + 12 : ip_off + 16])
        dst_ip = ".".join(str(b) for b in pkt[ip_off + 16 : ip_off + 20])
        udp_off = ip_off + ihl
        sport, dport, _, _ = UDP_HDR.unpack_from(pkt, udp_off)
        if sport != 53 and dport != 53:
            continue
        dns = parse_dns(pkt[udp_off + UDP_HDR.size :])
        if dns and getattr(dns, "is_response", False):
            dns_resp += 1
            det.observe(dns, src_ip=src_ip, dst_ip=dst_ip, ts=ts)

    print(f"{path}: dns_responses={dns_resp}, alerts={len(det.alerts)}")
    for a in det.alerts[:5]:
        print("  ", a.to_dict())


if __name__ == "__main__":
    run_dns("pcaps/benign1.pcap")
    run_dns("pcaps/DNSspoofing-stu.pcap")
