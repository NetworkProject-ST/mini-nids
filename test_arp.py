import struct
from parser.headers import ETH_HDR, PCAP_GLOBAL_HDR
from parser.l3_l4 import parse_arp
from detectors.arp_spoofing import ArpSpoofingDetector


def iter_packets(path: str):
    with open(path, "rb") as f:
        ghdr = f.read(PCAP_GLOBAL_HDR.size)
        if len(ghdr) < PCAP_GLOBAL_HDR.size:
            return
        magic_le = struct.unpack("<I", ghdr[:4])[0]

        if magic_le in (0xA1B2C3D4, 0xD4C3B2A1):
            magic_be = struct.unpack(">I", ghdr[:4])[0]
            if magic_be == 0xA1B2C3D4:
                endian = ">"
            elif magic_le == 0xA1B2C3D4:
                endian = "<"
            else:
                endian = "<" if magic_le == 0xD4C3B2A1 else ">"
            pkt_hdr = struct.Struct(endian + "IIII")
            while True:
                phdr = f.read(pkt_hdr.size)
                if len(phdr) < pkt_hdr.size:
                    break
                ts_sec, ts_usec, incl_len, _ = pkt_hdr.unpack(phdr)
                pkt = f.read(incl_len)
                if len(pkt) < incl_len:
                    break
                yield ts_sec + ts_usec / 1_000_000, pkt
        elif magic_le == 0x0A0D0D0A:
            f.seek(0)
            endian = "<"
            while True:
                bhdr = f.read(8)
                if len(bhdr) < 8:
                    break
                blk_type, blk_len = struct.unpack(endian + "II", bhdr)
                if blk_type == 0x0A0D0D0A:
                    blk_type, blk_len = struct.unpack("<II", bhdr)
                    bom = f.read(4)
                    if len(bom) < 4:
                        break
                    endian = "<" if bom == b"\x4d\x3c\x2b\x1a" else ">"
                    rem = max(0, blk_len - 12)
                    if rem:
                        f.seek(rem, 1)
                    pad = (4 - (blk_len % 4)) % 4
                    if pad:
                        f.seek(pad, 1)
                    continue
                if blk_len < 12:
                    break
                body = f.read(blk_len - 8)
                if len(body) < blk_len - 8:
                    break
                pad = (4 - (blk_len % 4)) % 4
                if pad:
                    f.seek(pad, 1)
                if blk_type == 6 and len(body) >= 24:
                    _, ts_hi, ts_lo, cap_len, _ = struct.unpack_from(endian + "IIIII", body, 0)
                    ts = ((ts_hi << 32) | ts_lo) / 1_000_000
                    pkt_start = 20
                    if pkt_start + cap_len <= len(body) - 4:
                        yield ts, body[pkt_start : pkt_start + cap_len]


def run_on(path: str):
    det = ArpSpoofingDetector()
    arp_count = 0
    for ts, pkt in iter_packets(path):
        if len(pkt) < ETH_HDR.size:
            continue
        eth_src, _, eth_type = ETH_HDR.unpack_from(pkt, 0)
        if eth_type == 0x0806:
            arp_count += 1
            arp = parse_arp(pkt[ETH_HDR.size :])
            if arp:
                eth_src_str = ":".join(f"{b:02x}" for b in eth_src)
                det.observe(arp, eth_src_mac=eth_src_str, ts=ts)
    print(f"{path}: arp_packets={arp_count}, alerts={len(det.alerts)}")
    for a in det.alerts[:5]:
        print("  ", a.to_dict())


if __name__ == "__main__":
    run_on("pcaps/benign1.pcap")
    run_on("pcaps/ARPspoofing-stu.pcap")
