"""
transport/envelope.py — Signed Message Envelope

Every message between agents is wrapped in an Envelope that carries:
  - the application payload
  - the sender's identity signature over (payload + nonce + timemap)
  - the full TimeMap chain
  - the one-time nonce
  - optional: forwarding metadata added by the Middleman

This is what travels on the wire (or between in-process agents in the demo).
"""
import sys as _sys, os as _os
_sys.path.insert(0, _os.path.join(_os.path.dirname(_os.path.abspath(__file__)), ".."))

import json
import uuid
import time
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from core import registry
from core.timemap import TimeMap


def _signable_core(payload, nonce, service_domain, sender_id, sender_role):
    """The dict that gets HMAC-signed — deterministic, no volatile fields."""
    return {
        "nonce":          nonce,
        "payload_hash":   _sha256_dict(payload),
        "sender_id":      sender_id,
        "sender_role":    sender_role,
        "service_domain": service_domain,
    }


def _sha256_dict(d):
    import hashlib
    return hashlib.sha256(registry.canonical_json(d)).hexdigest()


class Envelope:
    """
    Immutable signed container for one agent-to-agent message.

    Fields
    ------
    envelope_id     : UUID
    nonce           : one-time transaction ID
    service_domain  : "REAL_ESTATE" | "FOOD" | ...
    sender_id       : originating agent
    sender_role     : "ROLE:CONSUMER" | "ROLE:MIDDLEMAN" | "ROLE:MERCHANT"
    sender_sig      : HMAC-SHA256 over signable core
    payload         : application data dict
    timemap         : TimeMap instance
    forwarded_by    : set by Middleman when relaying
    mm_sig          : Middleman's signature (added during forwarding)
    """

    def __init__(self, envelope_id, nonce, service_domain,
                 sender_id, sender_role, sender_sig,
                 payload, timemap,
                 forwarded_by=None, mm_sig=None, mm_core=None):
        self.envelope_id    = envelope_id
        self.nonce          = nonce
        self.service_domain = service_domain
        self.sender_id      = sender_id
        self.sender_role    = sender_role
        self.sender_sig     = sender_sig
        self.payload        = payload
        self.timemap        = timemap
        self.forwarded_by   = forwarded_by
        self.mm_sig         = mm_sig
        self.mm_core        = mm_core   # stored internally only; never trusted from wire

    # ---- Factory --------------------------------------------------------------

    @classmethod
    def create(cls, payload, service_domain, sender_badge, timemap=None):
        """
        Build and sign a new envelope from the sender's badge.
        Appends a SENT entry to the TimeMap.
        """
        nonce       = registry.fresh_nonce()
        envelope_id = str(uuid.uuid4())
        tm          = timemap or TimeMap(envelope_id)

        core = _signable_core(
            payload, nonce, service_domain,
            sender_badge["agent_id"], sender_badge["role"]
        )
        sig = registry.sign_payload(core, sender_badge)

        tm.append("SENT", sender_badge["agent_id"], sender_badge)

        return cls(
            envelope_id    = envelope_id,
            nonce          = nonce,
            service_domain = service_domain,
            sender_id      = sender_badge["agent_id"],
            sender_role    = sender_badge["role"],
            sender_sig     = sig,
            payload        = payload,
            timemap        = tm,
        )

    # ---- Verification helpers -------------------------------------------------

    def verify_sender_sig(self, sender_badge) -> bool:
        """Verify the original sender's signature."""
        core = _signable_core(
            self.payload, self.nonce, self.service_domain,
            self.sender_id, self.sender_role
        )
        return registry.verify_signature(core, self.sender_sig, sender_badge)

    def verify_mm_sig(self, mm_badge) -> bool:
        """Verify the Middleman's forwarding signature.

        mm_core is NEVER trusted from wire — reconstruct it locally from the
        envelope's own fields using the same deterministic function the
        Middleman used when signing.  This prevents canonicalization attacks
        where a malicious forwarder supplies a crafted mm_core to pass sig checks.
        """
        if not self.mm_sig or not self.forwarded_by:
            return False
        # Reconstruct mm_core identically to _mm_core_dict() in middleman.py
        mm_core = {
            "envelope_id":    self.envelope_id,
            "forwarded_by":   self.forwarded_by or "",
            "nonce":          self.nonce,
            "sender_id":      self.sender_id,
            "sender_role":    self.sender_role,
            "service_domain": self.service_domain,
        }
        return registry.verify_signature(mm_core, self.mm_sig, mm_badge)

    # ---- Serialisation --------------------------------------------------------

    def to_dict(self):
        return {
            "envelope_id":    self.envelope_id,
            "nonce":          self.nonce,
            "service_domain": self.service_domain,
            "sender_id":      self.sender_id,
            "sender_role":    self.sender_role,
            "sender_sig":     self.sender_sig,
            "payload":        self.payload,
            "timemap":        self.timemap.to_dict(),
            "forwarded_by":   self.forwarded_by,
            "mm_sig":         self.mm_sig,
            # mm_core is NOT serialised to wire — receiver reconstructs it
        }

    @classmethod
    def from_dict(cls, d):
        return cls(
            envelope_id    = d["envelope_id"],
            nonce          = d["nonce"],
            service_domain = d["service_domain"],
            sender_id      = d["sender_id"],
            sender_role    = d["sender_role"],
            sender_sig     = d["sender_sig"],
            payload        = d["payload"],
            timemap        = TimeMap.from_dict(d["timemap"]),
            forwarded_by   = d.get("forwarded_by"),
            mm_sig         = d.get("mm_sig"),
        )
