from parser.headers import ETH_HDR
from parser.l3_l4 import IPV4_HDR, TCP_HDR
from detectors.port_scan import PortScanDetector
from detectors.syn_flood import SynFloodDetector
from test_arp import iter_packets


def run_tcp(path: str) -> None:
    ps = PortScanDetector()
    sf = SynFloodDetector()
    tcp_n = 0

    for ts, pkt in iter_packets(path):
        if len(pkt) < ETH_HDR.size + IPV4_HDR.size + TCP_HDR.size:
            continue
        _, _, eth_type = ETH_HDR.unpack_from(pkt, 0)
        if eth_type != 0x0800:
            continue
        ip_off = ETH_HDR.size
        ihl = (pkt[ip_off] & 0x0F) * 4
        if ihl < 20 or len(pkt) < ip_off + ihl + TCP_HDR.size:
            continue
        if pkt[ip_off + 9] != 6:
            continue
        src_ip = ".".join(str(b) for b in pkt[ip_off + 12 : ip_off + 16])
        dst_ip = ".".join(str(b) for b in pkt[ip_off + 16 : ip_off + 20])
        tcp_off = ip_off + ihl
        _, dst_port, _, _, _, _, tcp_flags, _, _ = TCP_HDR.unpack_from(pkt, tcp_off)
        tcp_flags = tcp_flags & 0x3F
        tcp_n += 1
        ps.observe(src_ip, dst_ip, dst_port, tcp_flags, ts)
        sf.observe(src_ip, dst_ip, tcp_flags, ts)

    print(f"{path}: tcp={tcp_n}, port_scan_alerts={len(ps.alerts)}, syn_flood_alerts={len(sf.alerts)}")
    for a in (ps.alerts + sf.alerts)[:5]:
        print("  ", a.to_dict())


if __name__ == "__main__":
    run_tcp("pcaps/benign1.pcap")
    run_tcp("pcaps/portScan-stu.pcap")
    run_tcp("pcaps/DoS-SYN-stu.pcap")
