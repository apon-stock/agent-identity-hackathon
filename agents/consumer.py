"""
agents/consumer.py — Consumer Agent (ROLE:CONSUMER)

One Consumer can send requests to MULTIPLE Merchants,
always routed through the Middleman.
"""
import sys as _sys, os as _os
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), ".."))


import time
from core import registry
from core.timemap import TimeMap, LatencyAnalyser, check_message_age
from transport.envelope import Envelope


class ConsumerAgent:
    """
    Represents a customer or tenant.
    - Builds signed requests bound to a service domain and merchant.
    - Receives responses from Middleman, verifies signatures and timestamps.
    - Runs its own latency analyser to detect anomalies on its side.
    """

    def __init__(self, badge, auth_mode="cookie"):
        """
        badge     : issued by registry.issue_badge()
        auth_mode : "cookie" (web) | "app" (hash-based)
        """
        self.badge        = badge
        self.agent_id     = badge["agent_id"]
        self.auth_mode    = auth_mode
        self.analyser     = LatencyAnalyser()
        self._sent: dict  = {}   # nonce -> envelope, for correlation
        self._cookie_token = None
        self._app_token    = None

    # ---- Auth ----------------------------------------------------------------

    def set_cookie_token(self, token):
        self._cookie_token = token

    def set_app_token(self, token):
        self._app_token = token

    # ---- Request building ----------------------------------------------------

    def build_request(self, merchant_id, action, payload_data, service_domain):
        """
        Build a signed Envelope directed at a specific merchant.
        Returns the Envelope (Middleman will relay it).
        """
        payload = {
            "action":      action,
            "merchant_id": merchant_id,
            "data":        payload_data,
            "auth_mode":   self.auth_mode,
        }
        env = Envelope.create(payload, service_domain, self.badge)
        self._sent[env.nonce] = {"envelope": env, "sent_ts": time.time()}
        return env

    # ---- Response handling ---------------------------------------------------

    def receive_response(self, response_env, mm_badge):
        """
        Validate a response relayed back through the Middleman.

        Steps:
          1. Verify Middleman's signature (not the original sender's —
             the response is FROM the Middleman).
          2. Check TimeMap age (replay guard).
          3. Correlate with sent request via nonce.
          4. Analyse round-trip latency.

        Returns a result dict with threat assessment.
        """
        result = {
            "envelope_id": response_env.envelope_id,
            "nonce":       response_env.nonce,
            "threats":     [],
            "accepted":    False,
        }

        # 1. MM signature
        if not response_env.verify_mm_sig(mm_badge):
            result["threats"].append({"kind": "SIGNATURE", "threat": "ALERT",
                                      "reason": "Middleman signature verification FAILED"})
            return result

        # 2. Replay guard
        age_check = check_message_age(response_env.timemap)
        if not age_check["ok"]:
            result["threats"].append({"kind": "REPLAY", **age_check})
            return result

        # 3. Correlate — response carries req_nonce in payload for correlation;
        #    the response envelope itself has its own new nonce (issued by Merchant).
        req_nonce   = response_env.payload.get("req_nonce", response_env.nonce)
        sent_record = self._sent.get(req_nonce)
        if not sent_record:
            result["threats"].append({"kind": "UNKNOWN_NONCE", "threat": "ALERT",
                                      "reason": "Response req_nonce does not match any sent request"})
            return result

        # 4. Round-trip latency
        rtt_ms = (time.time() - sent_record["sent_ts"]) * 1000
        lat    = self.analyser.analyse(self.agent_id, response_env.sender_id, rtt_ms)
        if lat["threat"] != "OK":
            result["threats"].append({"kind": "LATENCY", **lat})

        result["accepted"] = True
        result["rtt_ms"]   = round(rtt_ms, 3)
        result["timemap"]  = response_env.timemap.summary()
        result["payload"]  = response_env.payload
        return result
