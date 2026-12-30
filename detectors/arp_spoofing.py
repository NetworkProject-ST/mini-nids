from .alerts import Alert
from parser.l3_l4 import ArpPacket


class ArpSpoofingDetector:
    def __init__(self) -> None:
        self.ip_to_mac: dict[str, str] = {}
        self.alerts: list[Alert] = []

    def observe(self, arp: ArpPacket, eth_src_mac: str | None = None, ts: float | None = None) -> None:
        if arp.opcode != 2:  # تمرکز اولیه روی ARP Reply
            return

        ip = arp.sender_ip
        mac = arp.sender_mac.lower()

        if eth_src_mac and eth_src_mac.lower() != mac:
            self.alerts.append(
                Alert(
                    detector="arp_spoofing",
                    severity="high",
                    src=ip,
                    dst=arp.target_ip,
                    reason=f"ETH src MAC ({eth_src_mac.lower()}) != ARP sender MAC ({mac})",
                    timestamp=ts,
                )
            )

        prev_mac = self.ip_to_mac.get(ip)
        if prev_mac is None:
            self.ip_to_mac[ip] = mac
        elif prev_mac != mac:
            self.alerts.append(
                Alert(
                    detector="arp_spoofing",
                    severity="high",
                    src=ip,
                    dst=arp.target_ip,
                    reason=f"IP {ip} MAC changed from {prev_mac} to {mac}",
                    timestamp=ts,
                )
            )
            self.ip_to_mac[ip] = mac
