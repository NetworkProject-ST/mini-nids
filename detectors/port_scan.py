from collections import defaultdict
from .alerts import Alert


class PortScanDetector:
    def __init__(self, window_sec: float = 10.0, port_threshold: int = 20) -> None:
        self.window_sec = window_sec
        self.port_threshold = port_threshold
        # src_ip -> dict of dst_ip -> list of (ts, dst_port)
        self.events: dict[str, dict[str, list[tuple[float, int]]]] = defaultdict(lambda: defaultdict(list))
        self.alerted: set[tuple[str, str]] = set()
        self.alerts: list[Alert] = []

    def observe(self, src_ip: str, dst_ip: str, dst_port: int, tcp_flags: int, ts: float) -> None:
        # تمرکز روی بسته‌های SYN بدون ACK (اسکن اولیه پورت)
        if not ((tcp_flags & 0x02) and not (tcp_flags & 0x10)):
            return

        bucket = self.events[src_ip][dst_ip]
        bucket[:] = [(t, p) for (t, p) in bucket if (ts - t) <= self.window_sec]
        bucket.append((ts, dst_port))

        unique_ports = {p for _, p in bucket}
        key = (src_ip, dst_ip)
        if len(unique_ports) >= self.port_threshold and key not in self.alerted:
            self.alerted.add(key)
            self.alerts.append(
                Alert(
                    detector="port_scan",
                    severity="medium",
                    src=src_ip,
                    dst=dst_ip,
                    reason=f"Scanned {len(unique_ports)} unique ports within {self.window_sec}s",
                    timestamp=ts,
                )
            )
