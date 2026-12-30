from collections import defaultdict
from .alerts import Alert


class SynFloodDetector:
    def __init__(self, window_sec: float = 5.0, syn_threshold: int = 100) -> None:
        self.window_sec = window_sec
        self.syn_threshold = syn_threshold
        # dst_ip -> list of (ts, src_ip)
        self.syn_events: dict[str, list[tuple[float, str]]] = defaultdict(list)
        self.last_alert_ts: dict[str, float] = {}
        self.alerts: list[Alert] = []

    def observe(self, src_ip: str, dst_ip: str, tcp_flags: int, ts: float) -> None:
        if not ((tcp_flags & 0x02) and not (tcp_flags & 0x10)):
            return

        bucket = self.syn_events[dst_ip]
        bucket[:] = [(t, s) for (t, s) in bucket if (ts - t) <= self.window_sec]
        bucket.append((ts, src_ip))

        if len(bucket) >= self.syn_threshold:
            prev = self.last_alert_ts.get(dst_ip, -1e9)
            if ts - prev >= self.window_sec:
                self.last_alert_ts[dst_ip] = ts
                unique_srcs = len({s for _, s in bucket})
                self.alerts.append(
                    Alert(
                        detector="syn_flood",
                        severity="high",
                        src=f"multi({unique_srcs})",
                        dst=dst_ip,
                        reason=f"{len(bucket)} SYN packets to {dst_ip} within {self.window_sec}s",
                        timestamp=ts,
                    )
                )
