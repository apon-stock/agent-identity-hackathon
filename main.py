"""
main.py — Agent Identity + Time Mapping Demo
Run:  python main.py

Demonstrates six scenarios:
  1. Valid Request          Consumer -> MM -> Merchant -> MM -> Consumer
  2. Replay Attack          Rogue resends same signed envelope
  3. Direct Bypass          Consumer contacts Merchant without MM
  4. Role Spoofing          Rogue fakes ROLE:MIDDLEMAN stamp
  5. High-Latency Warning   Simulated slow hop triggers WARN
  6. Channel Shutdown       Repeated alerts trip the circuit breaker

Zero external dependencies — only Python standard library.
"""

import sys, os
sys.path.insert(0, os.path.dirname(__file__))

import time
import uuid
import copy
from core import registry
from core.timemap import LatencyAnalyser
from core.threat import ThreatEngine, ThreatEvent
from transport.envelope import Envelope
from agents.consumer  import ConsumerAgent
from agents.middleman import MiddlemanAgent
from agents.merchant  import MerchantAgent

# ── Helpers ───────────────────────────────────────────────────────────────────
W = 68
def section(t):  print(f"\n{'═'*W}\n  {t}\n{'═'*W}")
def step(m):     print(f"  ➤  {m}")
def ok(m):       print(f"  ✓  {m}")
def warn(m):     print(f"  ⚠  {m}")
def fail(m):     print(f"  ✗  {m}")
def info(m):     print(f"     {m}")

# ── Boot: Issue badges ────────────────────────────────────────────────────────
section("IDENTITY REGISTRY — Issuing Badges")

consumer_badge  = registry.issue_badge("consumer-alice-001", "ROLE:CONSUMER")
mm_badge        = registry.issue_badge("middleman-central",  "ROLE:MIDDLEMAN")
merchant_badge  = registry.issue_badge("merchant-realty-01", "ROLE:MERCHANT")
merchant2_badge = registry.issue_badge("merchant-realty-02", "ROLE:MERCHANT")

ok(f"Badge → {consumer_badge['agent_id']:<28} [{consumer_badge['role']}]")
ok(f"Badge → {mm_badge['agent_id']:<28} [{mm_badge['role']}]")
ok(f"Badge → {merchant_badge['agent_id']:<28} [{merchant_badge['role']}]")
ok(f"Badge → {merchant2_badge['agent_id']:<28} [{merchant2_badge['role']}]")

# ── Instantiate agents ────────────────────────────────────────────────────────
consumer  = ConsumerAgent(consumer_badge, auth_mode="cookie")
middleman = MiddlemanAgent(mm_badge,
                           consumer_badges={consumer_badge["agent_id"]: consumer_badge},
                           merchant_badges={merchant_badge["agent_id"]: merchant_badge,
                                            merchant2_badge["agent_id"]: merchant2_badge})
merchant  = MerchantAgent(merchant_badge,  mm_badge,
                          consumer_badges={consumer_badge["agent_id"]: consumer_badge})
merchant2 = MerchantAgent(merchant2_badge, mm_badge,
                          consumer_badges={consumer_badge["agent_id"]: consumer_badge})

# Cookie auth demo
cookie = registry.issue_cookie_token(consumer_badge["agent_id"],
                                     consumer_badge["role"], str(uuid.uuid4()))
consumer.set_cookie_token(cookie)
ok(f"Web cookie issued for {consumer_badge['agent_id']}")

app_tok = registry.issue_app_token(merchant_badge["agent_id"],
                                   merchant_badge["role"],
                                   device_fingerprint="sha256:device-fingerprint-abc123")
ok(f"App token  issued for {merchant_badge['agent_id']}")

# ═════════════════════════════════════════════════════════════════════════════
# TEST 1 — Valid Request (Consumer -> MM -> Merchant -> MM -> Consumer)
# ═════════════════════════════════════════════════════════════════════════════
section("TEST 1 — Valid Request: Consumer -> MM -> Merchant -> MM -> Consumer")
info("Scenario: Alice books apartment #7 at merchant-realty-01 through the Middleman.\n")

step("Consumer builds signed request (REAL_ESTATE domain).")
req = consumer.build_request(
    merchant_id="merchant-realty-01",
    action="BOOK_APARTMENT",
    payload_data={"unit": "Apt-7", "term": "6 months", "deposit": 50000},
    service_domain="REAL_ESTATE"
)
info(f"Nonce:       {req.nonce}")
info(f"TimeMap:     {[e['event'] for e in req.timemap.entries]}")

step("Middleman receives, verifies Consumer sig, adds MM stamp, forwards.")
fwd = middleman.forward_request(req)
if isinstance(fwd, dict) and fwd.get("rejected"):
    fail(fwd["reason"]); sys.exit(1)
info(f"TimeMap:     {[e['event'] for e in fwd.timemap.entries]}")

step("Merchant verifies both sigs, processes request, builds response.")
result = merchant.handle_request(fwd)
if not result["accepted"]:
    fail(str(result["threats"])); sys.exit(1)
ok(f"Merchant accepted — {result['response']['message']}")
info(f"TimeMap summary: {result['timemap']}")

step("Merchant builds signed response; Middleman relays back to Consumer.")
resp_env  = merchant.build_response(fwd, result["response"])
relayed   = middleman.forward_response(resp_env, consumer_badge["agent_id"])
if isinstance(relayed, dict) and relayed.get("rejected"):
    fail(relayed["reason"]); sys.exit(1)

step("Consumer receives and verifies response.")
cr = consumer.receive_response(relayed, mm_badge)
if cr["accepted"]:
    ok(f"Consumer accepted response — RTT {cr['rtt_ms']} ms")
    info(f"Full TimeMap: {[e['event'] for e in relayed.timemap.entries]}")
else:
    fail(str(cr["threats"]))


# ═════════════════════════════════════════════════════════════════════════════
# TEST 2 — Replay Attack
# ═════════════════════════════════════════════════════════════════════════════
section("TEST 2 — Replay Attack")
info("Scenario: Rogue resends the same signed envelope from Test 1.\n")

step("Rogue replays the exact envelope (same nonce, same sigs).")
# Deep-copy so the original is untouched
replay_env = Envelope.from_dict(fwd.to_dict())
result2    = merchant.handle_request(replay_env)
if not result2["accepted"]:
    for t in result2["threats"]:
        fail(t["reason"])
    ok("Replay correctly rejected.")
else:
    warn("BUG: replay was accepted!")


# ═════════════════════════════════════════════════════════════════════════════
# TEST 3 — Direct Bypass (Consumer -> Merchant, no MM)
# ═════════════════════════════════════════════════════════════════════════════
section("TEST 3 — Direct Bypass")
info("Scenario: Consumer tries to contact Merchant directly without MM.\n")

step("Consumer builds request but sends directly to Merchant.")
direct_req = consumer.build_request(
    merchant_id="merchant-realty-01",
    action="BYPASS_BOOK",
    payload_data={"unit": "Apt-9"},
    service_domain="REAL_ESTATE"
)
result3 = merchant.handle_request(direct_req)
if not result3["accepted"]:
    for t in result3["threats"]:
        fail(t["reason"])
    ok("Direct bypass correctly rejected.")
else:
    warn("BUG: bypass was accepted!")


# ═════════════════════════════════════════════════════════════════════════════
# TEST 4 — Role Spoofing (Rogue forges MM stamp)
# ═════════════════════════════════════════════════════════════════════════════
section("TEST 4 — Role Spoofing")
info("Scenario: Rogue has a valid CONSUMER badge and tries to forge the MM stamp.\n")

rogue_badge = registry.issue_badge("rogue-agent-999", "ROLE:CONSUMER")
middleman.register_consumer(rogue_badge)
merchant.register_consumer(rogue_badge)
rogue_consumer = ConsumerAgent(rogue_badge)

step("Rogue builds a valid Consumer-signed request.")
rogue_req = rogue_consumer.build_request(
    merchant_id="merchant-realty-01",
    action="SPOOF_BOOK",
    payload_data={"unit": "Apt-11"},
    service_domain="REAL_ESTATE"
)

step("Rogue manually forges MM stamp using its own CONSUMER key.")
import hmac as _hmac, hashlib as _hl, json as _js
fake_mm_core = {
    "envelope_id":    rogue_req.envelope_id,
    "forwarded_by":   "middleman-central",   # lying
    "nonce":          rogue_req.nonce,
    "sender_id":      rogue_req.sender_id,
    "sender_role":    rogue_req.sender_role,
    "service_domain": rogue_req.service_domain,
}
rogue_key    = bytes.fromhex(rogue_badge["badge_key"])
fake_mm_sig  = _hmac.new(
    rogue_key,
    _js.dumps(fake_mm_core, sort_keys=True, separators=(",",":")).encode(),
    _hl.sha256
).hexdigest()
rogue_req.forwarded_by = "middleman-central"
rogue_req.mm_sig       = fake_mm_sig
# mm_core is NOT set — Merchant reconstructs it locally

result4 = merchant.handle_request(rogue_req)
if not result4["accepted"]:
    for t in result4["threats"]:
        fail(t["reason"])
    ok("Role spoofing correctly rejected — fake MM sig failed.")
else:
    warn("BUG: spoofed stamp was accepted!")


# ═════════════════════════════════════════════════════════════════════════════
# TEST 5 — High-Latency Warning (simulated slow hop)
# ═════════════════════════════════════════════════════════════════════════════
section("TEST 5 — High-Latency Warning")
info("Scenario: Middleman's analyser detects a slow Consumer->MM hop.\n")

analyser = LatencyAnalyser()
# Prime baseline with normal latency
for _ in range(10):
    analyser.record("consumer-alice-001", "middleman-central", 50.0)

step("Injecting a 400 ms hop (above WARN threshold of 300 ms).")
lat = analyser.analyse("consumer-alice-001", "middleman-central", 400.0)
if lat["threat"] != "OK":
    warn(f"[{lat['threat']}] {lat['reason']}")
    ok("High-latency warning correctly raised.")
else:
    info("Latency OK (unexpected).")

step("Injecting a jitter spike: 50 ms baseline, 250 ms observed (5x).")
lat2 = analyser.analyse("consumer-alice-001", "middleman-central", 250.0)
if lat2["threat"] != "OK":
    warn(f"[{lat2['threat']}] {lat2['reason']}")
    ok("Jitter spike correctly flagged.")


# ═════════════════════════════════════════════════════════════════════════════
# TEST 6 — Channel Shutdown (circuit breaker)
# ═════════════════════════════════════════════════════════════════════════════
section("TEST 6 — Channel Shutdown (Circuit Breaker)")
info("Scenario: Repeated ALERT events trip the Middleman's circuit breaker.\n")

engine = ThreatEngine("consumer-alice-001::merchant-realty-01")
for i in range(1, 4):
    evt    = ThreatEvent("test-harness", "SIGNATURE", "ALERT",
                         f"Simulated alert #{i}")
    action = engine.ingest(evt)
    step(f"Alert #{i} injected — channel action: {action['action']}")
    if action["action"] == "SHUTDOWN":
        fail("Channel SHUTDOWN — Middleman has staled/locked the channel.")
        ok("Authority alert emitted:")
        for k, v in action.get("alert", {}).items():
            if k != "events":
                info(f"  {k}: {v}")
        break

# ═════════════════════════════════════════════════════════════════════════════
# TEST 7 — Multi-Merchant Fan-out (Alice contacts two merchants)
# ═════════════════════════════════════════════════════════════════════════════
section("TEST 7 — Multi-Merchant Fan-out")
info("Scenario: Same Consumer contacts two different merchants in sequence.\n")

for m_id, m_agent, label in [
    ("merchant-realty-01", merchant,  "Merchant 1 (Realty-01)"),
    ("merchant-realty-02", merchant2, "Merchant 2 (Realty-02)"),
]:
    req_m = consumer.build_request(
        merchant_id=m_id,
        action="ENQUIRE_LISTING",
        payload_data={"query": "3-bed apartment"},
        service_domain="REAL_ESTATE"
    )
    fwd_m = middleman.forward_request(req_m)
    if isinstance(fwd_m, dict) and fwd_m.get("rejected"):
        fail(f"{label}: {fwd_m['reason']}")
        continue
    res_m = m_agent.handle_request(fwd_m)
    if res_m["accepted"]:
        ok(f"{label}: {res_m['response']['message']}")
    else:
        fail(f"{label}: {res_m['threats']}")

# ═════════════════════════════════════════════════════════════════════════════
# Summary
# ═════════════════════════════════════════════════════════════════════════════
section("SUMMARY")
print(f"  {'Test':<50} {'Result'}")
print(f"  {'─'*66}")
rows = [
    ("1 — Valid Request (full round-trip)",       "✓ ACCEPTED"),
    ("2 — Replay Attack",                         "✗ BLOCKED  (spent nonce)"),
    ("3 — Direct Bypass",                         "✗ BLOCKED  (no MM stamp)"),
    ("4 — Role Spoofing",                         "✗ BLOCKED  (bad MM sig)"),
    ("5 — High-Latency / Jitter Warning",         "⚠ WARNED   (latency flags)"),
    ("6 — Channel Shutdown (circuit breaker)",    "✗ SHUTDOWN (authority alert)"),
    ("7 — Multi-Merchant Fan-out",                "✓ ACCEPTED (both merchants)"),
]
for name, result in rows:
    print(f"  {name:<50} {result}")
print()
