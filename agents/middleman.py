"""
agents/middleman.py — Middleman Agent (ROLE:MIDDLEMAN)

Central trusted broker. All Consumer <-> Merchant traffic passes through here.
Responsibilities:
  - Verify Consumer identity and signature on every inbound request
  - Verify Merchant identity and signature on every inbound response
  - Add own signature and TimeMap FORWARDED stamp before relaying
  - Run ThreatEngine per channel; STALE or SHUTDOWN on anomalies
  - Alert authority on critical threats
  - Maintain latency baselines for all routes it observes
"""
import sys as _sys, os as _os
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), ".."))


import time
from core import registry
from core.timemap import (TimeMap, LatencyAnalyser,
                          check_message_age, check_clock_skew, verify_entry)
from core.threat import ThreatEngine, ThreatEvent
from transport.envelope import Envelope


def _mm_core_dict(env):
    """Reconstruct the mm_core dict from envelope fields (never trusted from wire)."""
    return {
        "envelope_id":    env.envelope_id,
        "forwarded_by":   env.forwarded_by or "",
        "nonce":          env.nonce,
        "sender_id":      env.sender_id,
        "sender_role":    env.sender_role,
        "service_domain": env.service_domain,
    }


class MiddlemanAgent:
    """
    Central trusted broker.

    Constructor args
    ----------------
    badge            : ROLE:MIDDLEMAN badge
    consumer_badges  : dict  { agent_id -> badge }
    merchant_badges  : dict  { agent_id -> badge }
    """

    def __init__(self, badge, consumer_badges=None, merchant_badges=None):
        self.badge           = badge
        self.agent_id        = badge["agent_id"]
        self.consumer_badges = consumer_badges or {}
        self.merchant_badges = merchant_badges or {}
        self.analyser        = LatencyAnalyser()
        self._channels: dict[str, ThreatEngine] = {}   # channel_key -> ThreatEngine
        self._used_nonces: set = set()
        self._authority_log: list = []

    # ---- Channel management --------------------------------------------------

    def _channel(self, consumer_id, merchant_id) -> ThreatEngine:
        key = f"{consumer_id}::{merchant_id}"
        if key not in self._channels:
            self._channels[key] = ThreatEngine(key)
        return self._channels[key]

    def _ingest(self, consumer_id, merchant_id, kind, threat, reason, metadata=None) -> dict:
        ch  = self._channel(consumer_id, merchant_id)
        evt = ThreatEvent(self.agent_id, kind, threat, reason, metadata)
        action = ch.ingest(evt)
        if action["action"] in ("STALE", "SHUTDOWN"):
            self._authority_log.append(action.get("alert", {}))
        return action

    # ---- Forward request: Consumer -> Merchant --------------------------------

    def forward_request(self, env: Envelope) -> Envelope | dict:
        """
        Validate inbound Consumer request and relay to Merchant.

        Returns enriched Envelope on success, or error dict on rejection.
        """
        consumer_id = env.sender_id
        merchant_id = env.payload.get("merchant_id")

        # A. Role check
        if env.sender_role != "ROLE:CONSUMER":
            return self._reject(consumer_id, merchant_id, "SIGNATURE",
                                "ALERT", f"Expected ROLE:CONSUMER, got {env.sender_role!r}")

        # B. Consumer badge lookup
        c_badge = self.consumer_badges.get(consumer_id)
        if not c_badge:
            return self._reject(consumer_id, merchant_id, "SIGNATURE",
                                "ALERT", f"Unknown consumer {consumer_id!r}")

        # C. Replay guard
        age = check_message_age(env.timemap)
        if not age["ok"]:
            return self._reject(consumer_id, merchant_id, "REPLAY",
                                age["threat"], age["reason"])

        # D. Nonce deduplication
        if env.nonce in self._used_nonces:
            return self._reject(consumer_id, merchant_id, "REPLAY",
                                "BLOCKED", f"Nonce {env.nonce!r} already spent")

        # E. Consumer signature
        if not env.verify_sender_sig(c_badge):
            return self._reject(consumer_id, merchant_id, "SIGNATURE",
                                "ALERT", "Consumer signature verification FAILED")

        # F. TimeMap entry signatures (verify every entry we received)
        for entry in env.timemap.entries:
            b = self.consumer_badges.get(entry["agent_id"])
            if b and not verify_entry(entry, b):
                return self._reject(consumer_id, merchant_id, "TIMEMAP",
                                    "ALERT", f"TimeMap entry tampered for {entry['agent_id']!r}")

        # G. Latency analysis (Consumer -> Middleman hop)
        if len(env.timemap.entries) >= 1:
            hop_ms = (time.time() - env.timemap.entries[-1]["ts"]) * 1000
            lat    = self.analyser.analyse(consumer_id, self.agent_id, hop_ms)
            if lat["threat"] != "OK":
                action = self._ingest(consumer_id, merchant_id, "LATENCY",
                                      lat["threat"], lat["reason"], lat)
                if action["action"] in ("STALE", "SHUTDOWN"):
                    return action

        # H. Mark nonce spent AFTER all checks pass
        self._used_nonces.add(env.nonce)

        # I. Add Middleman stamp and forward
        # mm_core contains ONLY stable structural fields — no volatile timestamps.
        # fwd_ts is recorded inside the signed TimeMap entry, not inside mm_core,
        # so Merchant can reconstruct the exact same dict for signature verification.
        env.timemap.append("FORWARDED", self.agent_id, self.badge)
        env.forwarded_by = self.agent_id
        mm_core          = _mm_core_dict(env)   # pure structural fields only
        env.mm_core      = mm_core
        env.mm_sig       = registry.sign_payload(mm_core, self.badge)

        self._ingest(consumer_id, merchant_id, "LATENCY", "OK", "request forwarded")
        return env

    # ---- Forward response: Merchant -> Consumer --------------------------------

    def forward_response(self, env: Envelope, original_consumer_id: str) -> Envelope | dict:
        """
        Validate Merchant response and relay back to Consumer.
        """
        merchant_id = env.sender_id

        if env.sender_role != "ROLE:MERCHANT":
            return self._reject(original_consumer_id, merchant_id, "SIGNATURE",
                                "ALERT", f"Expected ROLE:MERCHANT, got {env.sender_role!r}")

        m_badge = self.merchant_badges.get(merchant_id)
        if not m_badge:
            return self._reject(original_consumer_id, merchant_id, "SIGNATURE",
                                "ALERT", f"Unknown merchant {merchant_id!r}")

        if not env.verify_sender_sig(m_badge):
            return self._reject(original_consumer_id, merchant_id, "SIGNATURE",
                                "ALERT", "Merchant signature verification FAILED")

        age = check_message_age(env.timemap)
        if not age["ok"]:
            return self._reject(original_consumer_id, merchant_id, "REPLAY",
                                age["threat"], age["reason"])

        # Latency: Merchant -> Middleman hop
        if len(env.timemap.entries) >= 1:
            hop_ms = (time.time() - env.timemap.entries[-1]["ts"]) * 1000
            lat    = self.analyser.analyse(merchant_id, self.agent_id, hop_ms)
            if lat["threat"] != "OK":
                action = self._ingest(original_consumer_id, merchant_id, "LATENCY",
                                      lat["threat"], lat["reason"], lat)
                if action["action"] in ("STALE", "SHUTDOWN"):
                    return action

        # Add MM stamp for Consumer to verify (same stable-core approach)
        env.timemap.append("RELAYED", self.agent_id, self.badge)
        env.forwarded_by = self.agent_id
        mm_core          = _mm_core_dict(env)
        env.mm_core      = mm_core
        env.mm_sig       = registry.sign_payload(mm_core, self.badge)

        return env

    # ---- Helpers -------------------------------------------------------------

    def _reject(self, consumer_id, merchant_id, kind, threat, reason) -> dict:
        action = self._ingest(consumer_id or "unknown", merchant_id or "unknown",
                              kind, threat, reason)
        return {"rejected": True, "kind": kind, "threat": threat,
                "reason": reason, "action": action}

    def register_consumer(self, badge):
        self.consumer_badges[badge["agent_id"]] = badge

    def register_merchant(self, badge):
        self.merchant_badges[badge["agent_id"]] = badge

    def channel_status(self, consumer_id, merchant_id) -> dict:
        key = f"{consumer_id}::{merchant_id}"
        ch  = self._channels.get(key)
        return ch.status() if ch else {"state": "OPEN", "event_count": 0}

    def authority_log(self) -> list:
        return list(self._authority_log)
