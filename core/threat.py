"""
core/threat.py — Threat Assessment & Circuit Breaker

The Middleman runs ThreatEngine to aggregate signals from both the
TimeMap and signature layer. It can STALE (pause) or SHUTDOWN a channel
and emit authority alerts.
"""

import time
import uuid

THREAT_WEIGHTS = {"OK": 0, "WARN": 1, "ALERT": 3, "BLOCKED": 10}
STALE_THRESHOLD    = 4   # combined score to stale the channel
SHUTDOWN_THRESHOLD = 8   # combined score to shut it down


class ThreatEvent:
    def __init__(self, source, kind, threat_level, reason, metadata=None):
        self.event_id     = str(uuid.uuid4())
        self.ts           = time.time()
        self.source       = source       # agent_id or subsystem name
        self.kind         = kind         # "LATENCY" | "REPLAY" | "SIGNATURE" | "SKEW" | ...
        self.threat_level = threat_level # "OK" | "WARN" | "ALERT" | "BLOCKED"
        self.reason       = reason
        self.metadata     = metadata or {}

    def to_dict(self):
        return {
            "event_id":     self.event_id,
            "ts":           self.ts,
            "source":       self.source,
            "kind":         self.kind,
            "threat_level": self.threat_level,
            "reason":       self.reason,
            "metadata":     self.metadata,
        }


class ThreatEngine:
    """
    Aggregates threat events per channel (consumer_id -> merchant_id).
    Applies a sliding score window and trips the circuit breaker.
    """

    def __init__(self, channel_id, score_window=10):
        self.channel_id   = channel_id
        self.score_window = score_window   # number of recent events to score
        self.events: list[ThreatEvent] = []
        self.state        = "OPEN"         # "OPEN" | "STALE" | "SHUTDOWN"
        self.stale_until  = None           # timestamp
        self.alerts_sent: list[dict] = []

    # ---- Event ingestion ------------------------------------------------------

    def ingest(self, event: ThreatEvent) -> dict:
        """
        Record an event and re-evaluate channel state.
        Returns an action dict: {"action": "PASS"|"STALE"|"SHUTDOWN", "reason": str}
        """
        self.events.append(event)
        return self._evaluate()

    def _recent_score(self) -> int:
        window = self.events[-self.score_window:]
        return sum(THREAT_WEIGHTS.get(e.threat_level, 0) for e in window)

    def _evaluate(self) -> dict:
        if self.state == "SHUTDOWN":
            return {"action": "SHUTDOWN", "reason": "channel permanently shut down"}

        score = self._recent_score()

        if score >= SHUTDOWN_THRESHOLD:
            self.state = "SHUTDOWN"
            alert      = self._emit_authority_alert("SHUTDOWN", score)
            return {"action": "SHUTDOWN", "reason": f"score {score} >= SHUTDOWN threshold", "alert": alert}

        if score >= STALE_THRESHOLD:
            self.state       = "STALE"
            self.stale_until = time.time() + 30   # stale for 30 s
            alert            = self._emit_authority_alert("STALE", score)
            return {"action": "STALE", "reason": f"score {score} >= STALE threshold", "alert": alert}

        # auto-recover from STALE if window cleared
        if self.state == "STALE" and time.time() > (self.stale_until or 0):
            self.state = "OPEN"

        return {"action": "PASS", "reason": f"score {score} — channel healthy"}

    # ---- Authority alert ------------------------------------------------------

    def _emit_authority_alert(self, action, score) -> dict:
        alert = {
            "alert_id":   str(uuid.uuid4()),
            "ts":         time.time(),
            "channel_id": self.channel_id,
            "action":     action,
            "score":      score,
            "events":     [e.to_dict() for e in self.events[-5:]],  # last 5 events
        }
        self.alerts_sent.append(alert)
        return alert

    # ---- Inspection -----------------------------------------------------------

    def status(self) -> dict:
        return {
            "channel_id":   self.channel_id,
            "state":        self.state,
            "score":        self._recent_score(),
            "event_count":  len(self.events),
            "alerts_sent":  len(self.alerts_sent),
            "stale_until":  self.stale_until,
        }
