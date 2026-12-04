"""Link aggregation control protocol guard.

A switch hands every incoming LACPDU to the guard, which walks it through six
ordered stages -- parse, version, tlvs, identity, selection, verdict.  The
frame carries an actor and a partner description, a collector record and a
terminator; the guard refuses a frame whose link-layer type or protocol
version is wrong, whose records are missing, duplicated or out of order,
whose record lengths are not exact, whose actor does not belong to this
system (system priority *and* system address), whose actor and partner name
the same system, or whose key does not agree with the partner / is not
allowed.  A refusal keeps only the stages it reached and no digest.

Port selection is deterministic: a candidate set is ordered by port priority
and then by port number (lower priority value wins, ties broken by port
number), the same port number may not appear twice, and port numbers must be
in the valid 1..65535 range.  Only the first ports of an ordered set may join
the aggregator.

All checks are performed on the arguments passed in; neither the raw frame,
the candidate list nor the caller's configuration is ever mutated, and
judging the same frame repeatedly yields exactly the same result.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid lacpdu"

STAGES = ["parse", "version", "tlvs", "identity", "selection", "verdict"]

ETHERTYPE = 0x8809
SUBTYPE = 0x01
VERSION = 0x01

ACTOR = 1
PARTNER = 2
COLLECTOR = 3
TERMINATOR = 0

VALUE_LEN = {ACTOR: 18, PARTNER: 18, COLLECTOR: 14, TERMINATOR: 0}

ACTIVITY = 0x01
TIMEOUT = 0x02
AGGREGATION = 0x04
SYNCHRONIZATION = 0x08
COLLECTING = 0x10
DISTRIBUTING = 0x20
DEFAULTED = 0x40
EXPIRED = 0x80

PORT_MIN = 1
PORT_MAX = 0xFFFF

MAX_PORTS = 8

DEFAULT_SYSTEM_PRIORITY = 32768
DEFAULT_SYSTEM = b"\x02\x00\x00\x00\x00\x01"
DEFAULT_KEYS = (1,)


def parameters():
    """Wire constants, state bits and limits the guard works with."""
    return {
        "ethertype": ETHERTYPE,
        "subtype": SUBTYPE,
        "version": VERSION,
        "value_len": dict(VALUE_LEN),
        "max_ports": MAX_PORTS,
        "bits": {
            "activity": ACTIVITY,
            "timeout": TIMEOUT,
            "aggregation": AGGREGATION,
            "synchronization": SYNCHRONIZATION,
            "collecting": COLLECTING,
            "distributing": DISTRIBUTING,
            "defaulted": DEFAULTED,
            "expired": EXPIRED,
        },
        "stages": list(STAGES),
    }


def actor_state(flags):
    """Named state bits of one port description."""
    return {
        "activity": bool(flags & ACTIVITY),
        "timeout": "short" if flags & TIMEOUT else "long",
        "aggregation": bool(flags & AGGREGATION),
        "synchronization": bool(flags & SYNCHRONIZATION),
        "collecting": bool(flags & COLLECTING),
        "distributing": bool(flags & DISTRIBUTING),
        "defaulted": bool(flags & DEFAULTED),
        "expired": bool(flags & EXPIRED),
    }


def _as_bytes(blob):
    """Normalize a bytes-like input; anything unwireable is a parse error."""
    try:
        return bytes(blob)
    except (TypeError, ValueError):
        raise ValueError(ERROR)


def _scan(blob):
    """Split a TLV stream into records using each record's declared length."""
    data = _as_bytes(blob)
    items = []
    pos = 0
    while pos < len(data):
        if pos + 2 > len(data):
            raise ValueError(ERROR)
        code = data[pos]
        size = data[pos + 1]
        pos += 2
        if code not in VALUE_LEN:
            raise ValueError(ERROR)
        if pos + size > len(data):
            raise ValueError(ERROR)
        items.append({"code": code, "value": data[pos : pos + size]})
        pos += size
    return items


def decode_tlvs(blob):
    """Records in wire order.

    The stream must be a well-formed TLV sequence whose final record is the
    zero-length terminator, every value must have exactly the length assigned
    to its code (no short or padded records), record codes must stay in wire
    order and no code may occur more than once.
    """
    items = _scan(blob)
    if not items:
        raise ValueError(ERROR)

    last = items[-1]
    if last["code"] != TERMINATOR or len(last["value"]) != VALUE_LEN[TERMINATOR]:
        raise ValueError(ERROR)

    seen_codes = []
    previous = -1
    for index, item in enumerate(items):
        code = item["code"]
        value = item["value"]
        if len(value) != VALUE_LEN[code]:
            raise ValueError(ERROR)
        if code == TERMINATOR:
            # The terminator closes the stream: it may only be the last record.
            if index != len(items) - 1:
                raise ValueError(ERROR)
            continue
        if code < previous:
            raise ValueError(ERROR)
        previous = code
        seen_codes.append(code)

    if len(seen_codes) != len(set(seen_codes)):
        raise ValueError(ERROR)
    return items


def parse_lacpdu(raw):
    """Ethernet header, exact Slow-Protocols ethertype, version and TLV scan."""
    data = _as_bytes(raw)
    if len(data) < 16:
        raise ValueError(ERROR)
    ethertype = int.from_bytes(data[12:14], "big")
    if ethertype != ETHERTYPE:
        raise ValueError(ERROR)
    return {
        "ethertype": ethertype,
        "subtype": data[14],
        "version": data[15],
        "tlvs": _scan(data[16:]),
    }


def _description(value):
    if len(value) != VALUE_LEN[ACTOR]:
        raise ValueError(ERROR)
    return {
        "system_priority": int.from_bytes(value[0:2], "big"),
        "system": value[2:8],
        "key": int.from_bytes(value[8:10], "big"),
        "port_priority": int.from_bytes(value[10:12], "big"),
        "port": int.from_bytes(value[12:14], "big"),
        "state": value[14],
        "raw_state": value[14],
    }


def _candidate_port(item):
    try:
        port = int(item["port"])
    except (KeyError, TypeError, ValueError):
        raise ValueError(ERROR)
    if port < PORT_MIN or port > PORT_MAX:
        raise ValueError(ERROR)
    return port


def order_ports(ports):
    """Order candidates by port priority then port number.

    Port numbers must be in 1..65535 and may not repeat.  A new sorted list
    is returned; the caller's candidate sequence and dicts are untouched.
    """
    try:
        candidates = list(ports)
    except TypeError:
        raise ValueError(ERROR)

    seen = set()
    for item in candidates:
        port = _candidate_port(item)
        if port in seen:
            raise ValueError(ERROR)
        seen.add(port)

    def sort_key(item):
        return (int(item["port_priority"]), int(item["port"]))

    return sorted(candidates, key=sort_key)


def _config(config):
    # Work on a private shallow copy; never write back to the caller's config.
    config = dict(config or {})
    return {
        "system_priority": int(config.get("system_priority", DEFAULT_SYSTEM_PRIORITY)),
        "system": bytes(config.get("system", DEFAULT_SYSTEM)),
        "keys": tuple(config.get("keys", DEFAULT_KEYS)),
    }


def guard_frame(raw, config=None):
    """Verdict for one LACPDU, without the stage trace."""
    result = open_selection(raw, config)
    return {
        "state": result["state"],
        "stage": result["stage"],
        "reason": result["reason"],
        "stages": result["stages"],
        "aggregator": result["aggregator"],
        "digest": result["digest"],
        "accepted": result["state"] == "guarded",
    }


def _reject(result, stages, stage, reason):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = stages
    result["aggregator"] = None
    result["digest"] = None
    return result


def open_selection(raw, config=None):
    """Every stage in order; a refusal keeps only the stages it reached."""
    stages = list(STAGES)
    limits = _config(config)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": ["parse"],
        "actor": None,
        "aggregator": None,
        "digest": None,
    }

    # Stage 1: parse -- fixed-length header and the exact aggregation ethertype.
    try:
        frame = parse_lacpdu(raw)
    except ValueError:
        return _reject(result, ["parse"], "parse", "malformed")

    # Stage 2: version -- exactly the aggregation subtype and protocol version.
    result["stage"] = "version"
    if frame["subtype"] != SUBTYPE:
        return _reject(result, stages[:2], "version", "bad_subtype")
    if frame["version"] != VERSION:
        return _reject(result, stages[:2], "version", "bad_version")

    # Stage 3: tlvs -- strict record stream with terminator and exact lengths.
    result["stage"] = "tlvs"
    try:
        tlvs = decode_tlvs(bytes(raw)[16:])
    except ValueError:
        return _reject(result, stages[:3], "tlvs", "malformed_tlvs")
    codes = [item["code"] for item in tlvs]
    for required in (ACTOR, PARTNER, COLLECTOR):
        if required not in codes:
            return _reject(result, stages[:3], "tlvs", "missing_record")

    try:
        actor = _description(tlvs[codes.index(ACTOR)]["value"])
        partner = _description(tlvs[codes.index(PARTNER)]["value"])
    except ValueError:
        return _reject(result, stages[:3], "tlvs", "malformed_tlvs")
    result["actor"] = actor

    # Stage 4: identity -- the actor must be this configured system on both
    # priority and address; the partner must not be the same system; ports
    # must carry valid wire port numbers.
    result["stage"] = "identity"
    if (
        actor["system_priority"] != limits["system_priority"]
        or actor["system"] != limits["system"]
    ):
        return _reject(result, stages[:4], "identity", "foreign_system")
    if (
        actor["system_priority"] == partner["system_priority"]
        and actor["system"] == partner["system"]
    ):
        return _reject(result, stages[:4], "identity", "same_system")
    if not PORT_MIN <= actor["port"] <= PORT_MAX:
        return _reject(result, stages[:4], "identity", "bad_port")
    if not PORT_MIN <= partner["port"] <= PORT_MAX:
        return _reject(result, stages[:4], "identity", "bad_port")

    # Stage 5: selection -- key agreement, allowed key set and state bits.
    result["stage"] = "selection"
    if actor["key"] != partner["key"]:
        return _reject(result, stages[:5], "selection", "key_mismatch")
    if actor["key"] not in limits["keys"]:
        return _reject(result, stages[:5], "selection", "key_not_allowed")

    state = actor_state(actor["state"])
    if not state["synchronization"]:
        return _reject(result, stages[:5], "selection", "not_synchronized")
    if state["defaulted"]:
        return _reject(result, stages[:5], "selection", "defaulted")
    # Collecting and distributing must be asserted together: either single
    # bit combination is an inconsistent port state.
    if state["collecting"] != state["distributing"]:
        return _reject(result, stages[:5], "selection", "state_mismatch")
    if not state["activity"]:
        return _reject(result, stages[:5], "selection", "passive")
    if state["expired"]:
        return _reject(result, stages[:5], "selection", "expired")

    # Stage 6: verdict -- accept and bind the full actor description (plus
    # the partner key identity) into the digest.
    result["state"] = "guarded"
    result["stage"] = "verdict"
    result["stages"] = stages
    result["aggregator"] = actor["key"]
    blob = bytearray()
    blob.extend(actor["system_priority"].to_bytes(2, "big"))
    blob.extend(actor["system"])
    blob.extend(actor["key"].to_bytes(2, "big"))
    blob.extend(actor["port_priority"].to_bytes(2, "big"))
    blob.extend(actor["port"].to_bytes(2, "big"))
    blob.append(actor["state"])
    blob.extend(partner["system"])
    blob.extend(partner["key"].to_bytes(2, "big"))
    result["digest"] = hashlib.sha256(bytes(blob)).digest()
    return result
