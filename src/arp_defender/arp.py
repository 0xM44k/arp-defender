"""ARP binding watcher.

A conflicting claim recommends isolating the offending MAC and pinning the
legitimate binding. It does not block the claimed IP: that address is the
victim of a spoof, and blocking it would create the outage.
"""

from __future__ import annotations

from typing import Any

from arp_defender.types import Packet, Proposal


def detect(packets: list[Packet], config: dict[str, Any]) -> tuple[list[Proposal], dict[str, object]]:
    static = {ip: mac for ip, mac in config["arp"]["bindings"].items()}
    learned: dict[str, str] = {}
    flaps: dict[str, int] = {}
    proposals: list[Proposal] = []
    seen: set[tuple[str, str, str]] = set()
    conflicts = 0

    def add(proposal: Proposal) -> None:
        key = (proposal.action, proposal.target, proposal.reason)
        if key in seen:
            return
        seen.add(key)
        proposals.append(proposal)

    for packet in packets:
        claim = packet.arp
        if claim is None:
            continue
        if packet.src_mac and packet.src_mac != claim.sender_mac:
            add(
                Proposal(
                    detector="arp",
                    action="alert",
                    target=claim.sender_ip,
                    severity="low",
                    reason="ethernet source MAC differs from the ARP sender MAC",
                    evidence={"ethernet_mac": packet.src_mac, "arp_mac": claim.sender_mac},
                )
            )
        expected = static.get(claim.sender_ip)
        if expected is not None:
            if claim.sender_mac != expected:
                conflicts += 1
                add(
                    Proposal(
                        detector="arp",
                        action="alert",
                        target=claim.sender_ip,
                        severity="high",
                        reason="static binding was claimed by a different MAC",
                        evidence={"legitimate_mac": expected, "claimed_mac": claim.sender_mac, "gratuitous": claim.sender_ip == claim.target_ip},
                    )
                )
                add(
                    Proposal(
                        detector="arp",
                        action="recommend_port_disable",
                        target=claim.sender_mac,
                        severity="high",
                        reason="conflicting ARP sender should be isolated at the switch",
                        evidence={"ip": claim.sender_ip},
                    )
                )
                add(
                    Proposal(
                        detector="arp",
                        action="pin_binding",
                        target=claim.sender_ip,
                        severity="medium",
                        reason="restore the static binding",
                        evidence={"mac": expected},
                    )
                )
            continue
        previous = learned.get(claim.sender_ip)
        if previous is None:
            learned[claim.sender_ip] = claim.sender_mac
            continue
        if previous == claim.sender_mac:
            continue
        flaps[claim.sender_ip] = flaps.get(claim.sender_ip, 0) + 1
        conflicts += 1
        add(
            Proposal(
                detector="arp",
                action="alert",
                target=claim.sender_ip,
                severity="high" if flaps[claim.sender_ip] >= config["arp"]["flap_limit"] else "medium",
                reason="learned IP binding changed MAC",
                evidence={"previous_mac": previous, "claimed_mac": claim.sender_mac, "changes": flaps[claim.sender_ip]},
            )
        )
        add(
            Proposal(
                detector="arp",
                action="recommend_port_disable",
                target=claim.sender_mac,
                severity="high",
                reason="new ARP sender should be isolated at the switch",
                evidence={"ip": claim.sender_ip},
            )
        )
        add(
            Proposal(
                detector="arp",
                action="pin_binding",
                target=claim.sender_ip,
                severity="medium",
                reason="keep the first observed binding until an operator confirms the change",
                evidence={"mac": previous},
            )
        )
        learned[claim.sender_ip] = claim.sender_mac
    if any(item.action == "block_ip" for item in proposals):
        raise RuntimeError("ARP defense must not block the claimed IP")
    return proposals, {"conflicts": conflicts, "learned": learned}
