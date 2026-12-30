import struct
from dataclasses import dataclass

ARP_HDR = struct.Struct("!HHBBH6s4s6s4s")
IPV4_HDR = struct.Struct("!BBHHHBBH4s4s")
TCP_HDR = struct.Struct("!HHIIBBHHH")
UDP_HDR = struct.Struct("!HHHH")
DNS_HDR = struct.Struct("!HHHHHH")


@dataclass
class ArpPacket:
    opcode: int
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str


@dataclass
class IPv4Packet:
    ihl: int
    proto: int
    src_ip: str
    dst_ip: str
    payload_offset: int


@dataclass
class TcpSegment:
    src_port: int
    dst_port: int
    seq: int
    ack: int
    data_offset: int
    flags: int
    payload_offset: int

    @property
    def syn(self) -> bool:
        return bool(self.flags & 0x02)

    @property
    def ack_flag(self) -> bool:
        return bool(self.flags & 0x10)

    @property
    def rst(self) -> bool:
        return bool(self.flags & 0x04)

    @property
    def fin(self) -> bool:
        return bool(self.flags & 0x01)


@dataclass
class UdpDatagram:
    src_port: int
    dst_port: int
    length: int
    payload_offset: int


@dataclass
class DnsMessage:
    txid: int
    flags: int
    is_response: bool
    qdcount: int
    ancount: int
    qname: str
    qtype: int | None


def _fmt_mac(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def _fmt_ip(raw: bytes) -> str:
    return ".".join(str(b) for b in raw)


def parse_arp(payload: bytes) -> ArpPacket | None:
    if len(payload) < ARP_HDR.size:
        return None
    _, _, _, _, opcode, smac, sip, tmac, tip = ARP_HDR.unpack_from(payload, 0)
    return ArpPacket(
        opcode=opcode,
        sender_mac=_fmt_mac(smac),
        sender_ip=_fmt_ip(sip),
        target_mac=_fmt_mac(tmac),
        target_ip=_fmt_ip(tip),
    )


def parse_ipv4(payload: bytes) -> IPv4Packet | None:
    if len(payload) < IPV4_HDR.size:
        return None
    ver_ihl, _, _, _, _, _, proto, _, src, dst = IPV4_HDR.unpack_from(payload, 0)
    version = ver_ihl >> 4
    ihl = (ver_ihl & 0x0F) * 4
    if version != 4 or ihl < IPV4_HDR.size or len(payload) < ihl:
        return None
    return IPv4Packet(
        ihl=ihl,
        proto=proto,
        src_ip=_fmt_ip(src),
        dst_ip=_fmt_ip(dst),
        payload_offset=ihl,
    )


def parse_tcp(payload: bytes) -> TcpSegment | None:
    if len(payload) < TCP_HDR.size:
        return None
    src_p, dst_p, seq, ack, off_res, flags, _, _, _ = TCP_HDR.unpack_from(payload, 0)
    data_offset = (off_res >> 4) * 4
    if data_offset < TCP_HDR.size or len(payload) < data_offset:
        return None
    return TcpSegment(
        src_port=src_p,
        dst_port=dst_p,
        seq=seq,
        ack=ack,
        data_offset=data_offset,
        flags=flags,
        payload_offset=data_offset,
    )


def parse_udp(payload: bytes) -> UdpDatagram | None:
    if len(payload) < UDP_HDR.size:
        return None
    src_p, dst_p, length, _ = UDP_HDR.unpack_from(payload, 0)
    return UdpDatagram(
        src_port=src_p,
        dst_port=dst_p,
        length=length,
        payload_offset=UDP_HDR.size,
    )


def _decode_dns_name(buf: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    pos = offset
    jumped = False
    next_offset = offset
    seen = set()

    while pos < len(buf):
        if pos in seen:
            break
        seen.add(pos)
        length = buf[pos]
        if length == 0:
            if not jumped:
                next_offset = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(buf):
                break
            ptr = ((length & 0x3F) << 8) | buf[pos + 1]
            if not jumped:
                next_offset = pos + 2
                jumped = True
            pos = ptr
            continue
        pos += 1
        labels.append(buf[pos : pos + length].decode("utf-8", errors="replace"))
        pos += length

    return ".".join(labels), next_offset


def parse_dns(payload: bytes) -> DnsMessage | None:
    if len(payload) < DNS_HDR.size:
        return None
    txid, flags, qdcount, ancount, _, _= DNS_HDR.unpack_from(payload, 0)
    is_response = bool(flags & 0x8000)

    qname = ""
    qtype: int | None = None
    pos = DNS_HDR.size
    if qdcount >= 1 and pos < len(payload):
        qname, pos = _decode_dns_name(payload, pos)
        if pos + 2 <= len(payload):
            qtype = struct.unpack_from("!H", payload, pos)[0]

    return DnsMessage(
        txid=txid,
        flags=flags,
        is_response=is_response,
        qdcount=qdcount,
        ancount=ancount,
        qname=qname,
        qtype=qtype,
    )
