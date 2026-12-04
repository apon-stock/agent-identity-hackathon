"""
core/timemap.py — Time Mapping & Latency Analysis Engine

Every message carries a TimeMap: a chain of (event, timestamp, agent_sig)
tuples that all three agents can inspect and compare.

Threat detection thresholds:
  LATENCY_WARN_MS   single hop latency that triggers a warning
  LATENCY_ALERT_MS  latency that triggers a security alert
  REPLAY_WINDOW_S   message older than this is treated as a replay
  CLOCK_SKEW_MS     max allowed clock difference between agents
  JITTER_RATIO      sudden variance spike triggers a warning

Standard library only: time, statistics, hmac, hashlib.
"""

import time
import statistics
import hmac
import hashlib

LATENCY_WARN_MS  = 300
LATENCY_ALERT_MS = 1500
REPLAY_WINDOW_S  = 30
CLOCK_SKEW_MS    = 500
JITTER_RATIO     = 3.0


def make_entry(event, agent_id, badge):
    ts   = time.time()
    core = f"{event}:{agent_id}:{ts:.6f}"
    key  = bytes.fromhex(badge["badge_key"])
    sig  = hmac.new(key, core.encode(), hashlib.sha256).hexdigest()
    return {"event": event, "agent_id": agent_id, "ts": ts, "entry_sig": sig}


def verify_entry(entry, badge):
    core     = f"{entry['event']}:{entry['agent_id']}:{entry['ts']:.6f}"
    key      = bytes.fromhex(badge["badge_key"])
    expected = hmac.new(key, core.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, entry["entry_sig"])


class TimeMap:
    def __init__(self, message_id, entries=None):
        self.message_id = message_id
        self.entries = list(entries or [])

    def append(self, event, agent_id, badge):
        entry = make_entry(event, agent_id, badge)
        self.entries.append(entry)
        return entry

    def to_dict(self):
        return {"message_id": self.message_id, "entries": self.entries}

    @classmethod
    def from_dict(cls, d):
        return cls(d["message_id"], d["entries"])

    def hop_latencies_ms(self):
        lats = []
        for i in range(1, len(self.entries)):
            lats.append((self.entries[i]["ts"] - self.entries[i-1]["ts"]) * 1000)
        return lats

    def total_latency_ms(self):
        if len(self.entries) < 2:
            return 0.0
        return (self.entries[-1]["ts"] - self.entries[0]["ts"]) * 1000

    def summary(self):
        hops = self.hop_latencies_ms()
        return {
            "message_id":       self.message_id,
            "hop_count":        len(hops),
            "hop_latencies_ms": [round(h, 3) for h in hops],
            "total_ms":         round(self.total_latency_ms(), 3),
            "mean_hop_ms":      round(statistics.mean(hops), 3) if hops else 0.0,
            "max_hop_ms":       round(max(hops), 3) if hops else 0.0,
        }


class LatencyAnalyser:
    def __init__(self, window=50):
        self._window  = window
        self._history = {}

    @staticmethod
    def route_key(src, dst):
        return f"{src}->{dst}"

    def record(self, src, dst, latency_ms):
        k   = self.route_key(src, dst)
        buf = self._history.setdefault(k, [])
        buf.append(latency_ms)
        if len(buf) > self._window:
            buf.pop(0)

    def analyse(self, src, dst, latency_ms):
        route    = self.route_key(src, dst)
        history  = self._history.get(route, [])
        baseline = statistics.mean(history) if history else None
        jitter   = (latency_ms / baseline) if baseline else None

        threat = "OK"
        reason = "nominal"

        if latency_ms >= LATENCY_ALERT_MS:
            threat = "ALERT"
            reason = f"hop {latency_ms:.0f}ms >= ALERT threshold {LATENCY_ALERT_MS}ms"
        elif latency_ms >= LATENCY_WARN_MS:
            threat = "WARN"
            reason = f"hop {latency_ms:.0f}ms >= WARN threshold {LATENCY_WARN_MS}ms"
        elif jitter and jitter >= JITTER_RATIO:
            threat = "WARN"
            reason = f"jitter spike {jitter:.1f}x baseline ({latency_ms:.0f}ms vs {baseline:.0f}ms)"

        self.record(src, dst, latency_ms)

        return {
            "route":        route,
            "latency_ms":   round(latency_ms, 3),
            "threat":       threat,
            "reason":       reason,
            "baseline_ms":  round(baseline, 3) if baseline else None,
            "jitter_ratio": round(jitter, 3) if jitter else None,
        }


def check_message_age(timemap, now=None):
    now = now or time.time()
    if not timemap.entries:
        return {"ok": False, "age_s": 0.0, "threat": "ALERT", "reason": "TimeMap has no entries"}
    age_s = now - timemap.entries[0]["ts"]
    if age_s > REPLAY_WINDOW_S:
        return {"ok": False, "age_s": round(age_s, 3), "threat": "BLOCKED",
                "reason": f"message {age_s:.1f}s old — replay window is {REPLAY_WINDOW_S}s"}
    if age_s < 0:
        return {"ok": False, "age_s": round(age_s, 3), "threat": "ALERT",
                "reason": f"message {abs(age_s)*1000:.0f}ms in future (clock skew/tamper)"}
    return {"ok": True, "age_s": round(age_s, 3), "threat": "OK", "reason": "within replay window"}


def check_clock_skew(ts_a, ts_b, label_a, label_b):
    skew_ms = abs(ts_a - ts_b) * 1000
    if skew_ms > CLOCK_SKEW_MS:
        return {"ok": False, "skew_ms": round(skew_ms, 3), "threat": "ALERT",
                "reason": f"clock skew {skew_ms:.0f}ms between {label_a} and {label_b} (threshold {CLOCK_SKEW_MS}ms)"}
    return {"ok": True, "skew_ms": round(skew_ms, 3), "threat": "OK", "reason": "clocks aligned"}
