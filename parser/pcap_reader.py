import struct
from collections import Counter
from .headers import ETH_HDR, PCAP_GLOBAL_HDR


def _parse_classic_pcap(f, first_hdr: bytes, path: str) -> dict:
    magic, *_ = PCAP_GLOBAL_HDR.unpack(first_hdr)
    endian = "<" if magic in (0xD4C3B2A1, 0x4D3CB2A1) else ">"
    pkt_hdr = struct.Struct(endian + "IIII")

    ethertypes = Counter()
    total_packets = 0
    total_bytes = 0

    while True:
        phdr = f.read(pkt_hdr.size)
        if len(phdr) < pkt_hdr.size:
            break
        _, _, incl_len, _ = pkt_hdr.unpack(phdr)
        pkt = f.read(incl_len)
        if len(pkt) < incl_len:
            break

        total_packets += 1
        total_bytes += incl_len
        if len(pkt) >= ETH_HDR.size:
            _, _, eth_type = ETH_HDR.unpack_from(pkt, 0)
            ethertypes[f"0x{eth_type:04x}"] += 1

    return {
        "file": path,
        "format": "pcap",
        "packets": total_packets,
        "bytes": total_bytes,
        "ethertypes": dict(ethertypes),
    }


def _parse_pcapng(f, first_hdr: bytes, path: str) -> dict:
    ethertypes = Counter()
    total_packets = 0
    total_bytes = 0

    f.seek(0)
    endian = "<"

    while True:
        bhdr = f.read(8)
        if len(bhdr) < 8:
            break

        blk_type, blk_len = struct.unpack(endian + "II", bhdr)
        if blk_type == 0x0A0D0D0A:
            blk_type, blk_len = struct.unpack("<II", bhdr)
            bom_bytes = f.read(4)
            if len(bom_bytes) < 4:
                break
            if bom_bytes == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom_bytes == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            if blk_len < 12:
                break
            rem = blk_len - 12
            if rem > 0:
                f.seek(rem, 1)
            pad = (4 - (blk_len % 4)) % 4
            if pad:
                f.seek(pad, 1)
            continue

        if blk_len < 12:
            break

        body_len = blk_len - 8
        body = f.read(body_len)
        if len(body) < body_len:
            break

        pad = (4 - (blk_len % 4)) % 4
        if pad:
            f.seek(pad, 1)

        if blk_type == 6 and len(body) >= 24:
            _, _, _, cap_len, _ = struct.unpack_from(endian + "IIIII", body, 0)
            pkt_start = 20
            pkt_end = pkt_start + cap_len
            if pkt_end <= len(body) - 4:
                pkt = body[pkt_start:pkt_end]
                total_packets += 1
                total_bytes += cap_len
                if len(pkt) >= ETH_HDR.size:
                    _, _, eth_type = ETH_HDR.unpack_from(pkt, 0)
                    ethertypes[f"0x{eth_type:04x}"] += 1

    return {
        "file": path,
        "format": "pcapng",
        "packets": total_packets,
        "bytes": total_bytes,
        "ethertypes": dict(ethertypes),
    }


def read_pcap(path: str) -> dict:
    with open(path, "rb") as f:
        ghdr = f.read(PCAP_GLOBAL_HDR.size)
        if len(ghdr) < PCAP_GLOBAL_HDR.size:
            raise ValueError("Invalid PCAP header")

        magic_le = struct.unpack("<I", ghdr[:4])[0]
        magic_be = struct.unpack(">I", ghdr[:4])[0]

        if magic_le in (0xA1B2C3D4, 0xD4C3B2A1) or magic_be in (0xA1B2C3D4, 0xD4C3B2A1):
            return _parse_classic_pcap(f, ghdr, path)
        if magic_le == 0x0A0D0D0A or magic_be == 0x0A0D0D0A:
            return _parse_pcapng(f, ghdr, path)

        raise ValueError(f"Unsupported magic: {hex(magic_le)}")
