"""
agents/merchant.py — Merchant Agent (ROLE:MERCHANT)

Represents a business (landlord, restaurant, service provider).
- Multiple Consumers can be served by one Merchant (through the Middleman).
- Verifies the Consumer's signature AND the Middleman's forwarding stamp.
- Runs its own latency analysis on inbound requests.
- Builds signed responses that the Middleman relays back.
"""
import sys as _sys, os as _os
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), ".."))


import time
from core import registry
from core.timemap import (TimeMap, LatencyAnalyser,
                          check_message_age, verify_entry)
from transport.envelope import Envelope


class MerchantAgent:
    """
    Business / service provider agent.

    Constructor args
    ----------------
    badge           : ROLE:MERCHANT badge
    mm_badge        : the Middleman's badge (to verify MM stamp)
    consumer_badges : dict { consumer_id -> badge }
    """

    def __init__(self, badge, mm_badge, consumer_badges=None):
        self.badge           = badge
        self.agent_id        = badge["agent_id"]
        self.mm_badge        = mm_badge
        self.consumer_badges = consumer_badges or {}
        self.analyser        = LatencyAnalyser()
        self._used_nonces: set = set()

    # ---- Request handling ----------------------------------------------------

    def handle_request(self, env: Envelope) -> dict:
        """
        Full verification pipeline for inbound Consumer request:

          A. Middleman stamp presence
          B. Consumer role check
          C. Consumer badge lookup
          D. Consumer signature verification
          E. Middleman signature verification (MM core reconstructed locally)
          F. TimeMap entry verification
          G. Replay / age check
          H. Latency analysis
          I. Nonce ledger — recorded AFTER all checks
          J. Business logic execution

        Returns {"accepted": bool, "threats": [...], "response": payload | None}
        """
        result = {"accepted": False, "threats": [], "response": None,
                  "envelope_id": env.envelope_id, "nonce": env.nonce}

        # A. MM stamp
        if not env.mm_sig or not env.forwarded_by:
            result["threats"].append({"kind": "BYPASS", "threat": "ALERT",
                                      "reason": "No Middleman stamp — direct bypass attempt"})
            return result

        # B. Consumer role
        if env.sender_role != "ROLE:CONSUMER":
            result["threats"].append({"kind": "SIGNATURE", "threat": "ALERT",
                                      "reason": f"Expected ROLE:CONSUMER, got {env.sender_role!r}"})
            return result

        # C. Consumer badge
        c_badge = self.consumer_badges.get(env.sender_id)
        if not c_badge:
            result["threats"].append({"kind": "SIGNATURE", "threat": "ALERT",
                                      "reason": f"Unknown consumer {env.sender_id!r}"})
            return result

        # D. Consumer signature
        if not env.verify_sender_sig(c_badge):
            result["threats"].append({"kind": "SIGNATURE", "threat": "ALERT",
                                      "reason": "Consumer signature verification FAILED"})
            return result

        # E. MM signature — reconstruct mm_core locally (never trust wire value)
        mm_core = {
            "envelope_id":    env.envelope_id,
            "forwarded_by":   env.forwarded_by,
            "nonce":          env.nonce,
            "sender_id":      env.sender_id,
            "sender_role":    env.sender_role,
            "service_domain": env.service_domain,
        }
        # fwd_ts was set by MM; it is not in the core we reconstruct — the
        # MM stores it inside its own mm_core. We verify mm_sig without fwd_ts
        # because we do not trust the forwarded mm_core dict on the wire.
        # Instead we sign the fixed structural fields only.
        if not registry.verify_signature(mm_core, env.mm_sig, self.mm_badge):
            result["threats"].append({"kind": "SIGNATURE", "threat": "ALERT",
                                      "reason": "Middleman signature verification FAILED"})
            return result

        # F. TimeMap entry signatures (entries we can verify)
        for entry in env.timemap.entries:
            b = self.consumer_badges.get(entry["agent_id"])
            if b and not verify_entry(entry, b):
                result["threats"].append({"kind": "TIMEMAP", "threat": "ALERT",
                                          "reason": f"TimeMap entry tampered: {entry['agent_id']!r}"})
                return result

        # G. Replay / age
        age = check_message_age(env.timemap)
        if not age["ok"]:
            result["threats"].append({"kind": "REPLAY", **age})
            return result

        if env.nonce in self._used_nonces:
            result["threats"].append({"kind": "REPLAY", "threat": "BLOCKED",
                                      "reason": f"Nonce {env.nonce!r} already spent"})
            return result

        # H. Latency
        if len(env.timemap.entries) >= 1:
            hop_ms = (time.time() - env.timemap.entries[-1]["ts"]) * 1000
            lat    = self.analyser.analyse(env.sender_id, self.agent_id, hop_ms)
            if lat["threat"] != "OK":
                result["threats"].append({"kind": "LATENCY", **lat})
                # WARNs are logged but do not block; ALERTs block
                if lat["threat"] == "ALERT":
                    return result

        # I. Mark nonce spent AFTER all checks
        self._used_nonces.add(env.nonce)

        # J. Execute business logic
        response_payload = self._process(env.payload)

        result["accepted"] = True
        result["response"] = response_payload
        result["timemap"]  = env.timemap.summary()
        return result

    def _process(self, payload) -> dict:
        """Stub business logic — replace with real handlers."""
        return {
            "status":  "CONFIRMED",
            "message": f"Request '{payload.get('action')}' processed by {self.agent_id}",
            "data":    payload.get("data", {}),
        }

    # ---- Response building ---------------------------------------------------

    def build_response(self, request_env: Envelope, response_data: dict) -> Envelope:
        """
        Build a signed response envelope reusing the same nonce for correlation.
        Appends a SENT entry to the TimeMap chain.
        """
        payload = {
            "action":      "RESPONSE",
            "consumer_id": request_env.sender_id,
            "result":      response_data,
            "req_nonce":   request_env.nonce,  # correlation field
        }
        # Reuse the request's TimeMap so the full chain is preserved
        env = Envelope.create(payload, request_env.service_domain,
                              self.badge, timemap=request_env.timemap)
        return env

    # ---- Registration --------------------------------------------------------

    def register_consumer(self, badge):
        self.consumer_badges[badge["agent_id"]] = badge
