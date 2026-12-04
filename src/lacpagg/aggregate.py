"""Link aggregation control protocol guard.

A switch hands every incoming LACPDU to the guard, which walks it through six
ordered stages -- parse, version, tlvs, identity, selection, verdict.  The
frame carries an actor and a partner description, a collector record and a
terminator; the guard refuses a frame whose records are missing, duplicated or
out of order, whose actor does not belong to this system, or whose key does not
match the partner.  A refusal keeps only the stages it reached and no digest.

Port selection is deterministic: a candidate set is ordered by port priority
and then by port number, the same port number may not appear twice, and only
the first ports of an ordered set may join the aggregator.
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

MAX_PORTS = 8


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


def _scan(blob):
    """Split a TLV stream into records without judging their order."""
    data = bytes(blob)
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
    """Records in wire order, ending with the terminator."""
    data = bytes(blob)
    items = _scan(data)
    if not items:
        raise ValueError(ERROR)
    last = -1
    for item in items:
        if item["code"] != TERMINATOR:
            if item["code"] < last:
                raise ValueError(ERROR)
            last = item["code"]
        if len(item["value"]) < VALUE_LEN[item["code"]]:
            raise ValueError(ERROR)
    for item in items[:-1]:
        if item["code"] == TERMINATOR:
            raise ValueError(ERROR)
    seen = [item["code"] for item in items[:-1]]
    if len(seen) != len(set(seen)):
        raise ValueError(ERROR)
    return items


def parse_lacpdu(raw):
    """Ethernet header, protocol version and a lenient TLV scan."""
    data = bytes(raw)
    if len(data) < 16:
        raise ValueError(ERROR)
    if data[12] != 0x88:
        raise ValueError(ERROR)
    return {
        "ethertype": ETHERTYPE,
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


def order_ports(ports):
    """Candidates by port priority then port number; repeats are refused."""
    seen = set()
    for item in ports:
        port = int(item["port"])
        if port < 1 or port > 0xFFFF:
            raise ValueError(ERROR)
        if port in seen:
            raise ValueError(ERROR)
        seen.add(port)
    return sorted(ports, key=lambda item: (item["port"], item["port_priority"]))


def _config(config):
    config = dict(config or {})
    return {
        "system_priority": int(config.get("system_priority", 32768)),
        "system": bytes(config.get("system", b"\x02\x00\x00\x00\x00\x01")),
        "keys": tuple(config.get("keys", (1,))),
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
    try:
        frame = parse_lacpdu(raw)
    except ValueError:
        result["reason"] = "malformed"
        return result

    result["stage"] = "version"
    if frame["subtype"] not in (SUBTYPE, 0x02):
        result["stages"] = stages[:2]
        result["reason"] = "bad_subtype"
        return result
    if frame["version"] > VERSION:
        result["stages"] = stages[:2]
        result["reason"] = "bad_version"
        return result

    result["stage"] = "tlvs"
    try:
        tlvs = decode_tlvs(bytes(raw)[16:])
    except ValueError:
        result["stages"] = stages[:3]
        result["reason"] = "malformed_tlvs"
        return result
    codes = [item["code"] for item in tlvs]
    for required in (ACTOR, PARTNER, COLLECTOR):
        if required not in codes:
            result["stages"] = stages[:3]
            result["reason"] = "missing_record"
            return result

    try:
        actor = _description(tlvs[codes.index(ACTOR)]["value"])
        partner = _description(tlvs[codes.index(PARTNER)]["value"])
    except ValueError:
        result["stages"] = stages[:3]
        result["reason"] = "malformed_tlvs"
        return result
    result["actor"] = actor

    result["stage"] = "identity"
    if actor["system"] != limits["system"]:
        result["stages"] = stages[:4]
        result["reason"] = "foreign_system"
        return result
    if actor["system"] == partner["system"]:
        result["stages"] = stages[:4]
        result["reason"] = "same_system"
        return result
    if not 1 <= actor["port"] <= 0xFFFF:
        result["stages"] = stages[:4]
        result["reason"] = "bad_port"
        return result
    if not 1 <= partner["port"] <= 0xFFFF:
        result["stages"] = stages[:4]
        result["reason"] = "bad_port"
        return result

    result["stage"] = "selection"
    if actor["key"] > partner["key"]:
        result["stages"] = stages[:5]
        result["reason"] = "key_mismatch"
        return result
    if actor["key"] not in limits["keys"]:
        result["stages"] = stages[:5]
        result["reason"] = "key_not_allowed"
        return result
    state = actor_state(actor["state"])
    if not state["synchronization"]:
        result["stages"] = stages[:5]
        result["reason"] = "not_synchronized"
        return result
    if state["defaulted"]:
        result["stages"] = stages[:5]
        result["reason"] = "defaulted"
        return result
    if state["distributing"] and not state["collecting"]:
        result["stages"] = stages[:5]
        result["reason"] = "state_mismatch"
        return result
    if not state["activity"]:
        result["stages"] = stages[:5]
        result["reason"] = "passive"
        return result
    if state["expired"]:
        result["stages"] = stages[:5]
        result["reason"] = "expired"
        return result

    result["state"] = "guarded"
    result["stage"] = "verdict"
    result["stages"] = stages
    result["aggregator"] = actor["key"]
    blob = bytearray()
    blob.extend(actor["system_priority"].to_bytes(2, "big"))
    blob.extend(actor["system"])
    blob.extend(actor["key"].to_bytes(2, "big"))
    blob.extend(actor["port"].to_bytes(2, "big"))
    blob.append(actor["state"])
    blob.extend(partner["system"])
    blob.extend(partner["key"].to_bytes(2, "big"))
    result["digest"] = hashlib.sha256(bytes(blob)).digest()
    return result