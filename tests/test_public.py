"""Public smoke tests for the LACP guard."""

from __future__ import annotations

import pytest

from lacpagg import (
    ACTOR,
    AGGREGATION,
    COLLECTING,
    DISTRIBUTING,
    MAX_PORTS,
    PARTNER,
    STAGES,
    SYNCHRONIZATION,
    TERMINATOR,
    ACTIVITY,
    actor_state,
    decode_tlvs,
    guard_frame,
    open_selection,
    order_ports,
    parameters,
    parse_lacpdu,
)

SYSTEM = b"\x02\x00\x00\x00\x00\x01"
PEER = b"\x02\x00\x00\x00\x00\x02"
STATE = ACTIVITY | AGGREGATION | SYNCHRONIZATION | COLLECTING | DISTRIBUTING


def description(
    system_priority=32768, system=SYSTEM, key=1, port_priority=1, port=1, state=STATE
):
    return (
        system_priority.to_bytes(2, "big")
        + system
        + key.to_bytes(2, "big")
        + port_priority.to_bytes(2, "big")
        + port.to_bytes(2, "big")
        + bytes([state])
        + b"\x00" * 3
    )


def tlv(code, value):
    return bytes([code, len(value)]) + value


def collector(delay=0):
    return delay.to_bytes(2, "big") + b"\x00" * 12


def lacpdu(
    actor=None,
    partner=None,
    record=None,
    term=True,
    ethertype=0x8809,
    subtype=1,
    version=1,
):
    left = description() if actor is None else actor
    right = description(system=PEER, port=2) if partner is None else partner
    middle = collector() if record is None else record
    body = tlv(ACTOR, left) + tlv(PARTNER, right) + tlv(3, middle)
    if term:
        body += tlv(TERMINATOR, b"")
    return (
        b"\x01\x80\xc2\x00\x00\x02"
        + SYSTEM
        + ethertype.to_bytes(2, "big")
        + bytes([subtype, version])
        + body
    )


def test_wire_header_and_protocol_version() -> None:
    with pytest.raises(ValueError):
        parse_lacpdu(b"\x01\x80\xc2\x00\x00\x02" + SYSTEM + b"\x88\x0a\x01\x01")
    with pytest.raises(ValueError):
        parse_lacpdu(lacpdu(ethertype=0x880A))
    assert guard_frame(lacpdu(subtype=2))["reason"] == "bad_subtype"
    assert guard_frame(lacpdu(version=0))["reason"] == "bad_version"
    assert guard_frame(lacpdu())["state"] == "guarded"
    assert parameters()["ethertype"] == 0x8809


def test_records_need_a_terminator_and_exact_lengths() -> None:
    with pytest.raises(ValueError):
        decode_tlvs(tlv(ACTOR, description()) + tlv(PARTNER, description()))
    assert guard_frame(lacpdu(term=False))["reason"] == "malformed_tlvs"
    long_collector = collector() + b"\x00"
    assert (guard_frame(lacpdu(record=long_collector))["stage"], guard_frame(lacpdu(record=long_collector))["reason"]) == ("tlvs", "malformed_tlvs")
    doubled = tlv(ACTOR, description()) + tlv(ACTOR, description())
    with pytest.raises(ValueError):
        decode_tlvs(doubled + tlv(PARTNER, description()) + tlv(3, collector()) + tlv(0, b""))
    assert tlv(0, b"")[1] == 0


def test_actor_identity_and_key_agreement() -> None:
    foreign_priority = description(system_priority=100)
    assert guard_frame(lacpdu(actor=foreign_priority))["reason"] == "foreign_system"
    assert guard_frame(lacpdu(actor=description(system=PEER)))["reason"] == "foreign_system"
    assert guard_frame(lacpdu(partner=description(system=SYSTEM, port=2)))["reason"] == (
        "same_system"
    )
    mismatched = description(key=1)
    peer_high = description(system=PEER, port=2, key=2)
    assert (guard_frame(lacpdu(actor=mismatched, partner=peer_high))["stage"], guard_frame(lacpdu(actor=mismatched, partner=peer_high))["reason"]) == ("selection", "key_mismatch")
    odd = description(state=ACTIVITY | AGGREGATION | SYNCHRONIZATION | COLLECTING)
    assert guard_frame(lacpdu(actor=odd))["reason"] == "state_mismatch"
    assert actor_state(STATE)["distributing"] is True


def test_ports_are_ordered_by_priority_then_number() -> None:
    ports = [
        {"port": 1, "port_priority": 10},
        {"port": 2, "port_priority": 5},
        {"port": 3, "port_priority": 5},
    ]
    ordered = order_ports(ports)
    assert [item["port"] for item in ordered] == [2, 3, 1]
    with pytest.raises(ValueError):
        order_ports([{"port": 1, "port_priority": 1}, {"port": 1, "port_priority": 2}])
    with pytest.raises(ValueError):
        order_ports([{"port": 0, "port_priority": 1}])
    assert MAX_PORTS == parameters()["max_ports"]


def test_digest_covers_the_actor_description() -> None:
    left = open_selection(lacpdu(actor=description(port_priority=7)))
    right = open_selection(lacpdu(actor=description(port_priority=9)))
    assert left["state"] == right["state"] == "guarded"
    assert left["digest"] != right["digest"]
    assert left["stages"] == STAGES
    assert open_selection(lacpdu())["digest"] == open_selection(lacpdu())["digest"]
    assert open_selection(lacpdu())["aggregator"] == 1