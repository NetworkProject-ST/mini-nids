from collections import defaultdict
from .alerts import Alert
from parser.l3_l4 import DnsMessage


class DnsSpoofingDetector:
    def __init__(self, window_sec: float = 5.0) -> None:
        self.window_sec = window_sec
        # qname -> list of (timestamp, src_ip, rdata_set_or_txid)
        self.history: dict[str, list[tuple[float, str, int]]] = defaultdict(list)
        self.alerts: list[Alert] = []

    def observe(self, dns: DnsMessage, src_ip: str, dst_ip: str, ts: float) -> None:
        if not dns.is_response or not dns.qname or dns.ancount == 0:
            return

        qname = dns.qname.lower()
        entries = self.history[qname]
        # نگه داشتن فقط رکوردهای داخل پنجره زمانی
        entries[:] = [e for e in entries if (ts - e[0]) <= self.window_sec]

        for prev_ts, prev_ip, prev_txid in entries:
            if prev_ip != src_ip:
                self.alerts.append(
                    Alert(
                        detector="dns_spoofing",
                        severity="high",
                        src=src_ip,
                        dst=dst_ip,
                        reason=f"Conflicting DNS response sources for {qname} ({prev_ip} vs {src_ip})",
                        timestamp=ts,
                    )
                )
                break

        entries.append((ts, src_ip, dns.txid))
