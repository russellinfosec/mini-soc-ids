"""Tests that Scapy packets convert into detector events correctly."""

import pytest

scapy = pytest.importorskip("scapy")

from scapy.layers.inet import IP, TCP, UDP  # noqa: E402
from scapy.layers.l2 import Ether  # noqa: E402

from mini_soc.capture import packet_to_event  # noqa: E402


def test_tcp_packet_becomes_event():
    packet = IP(src="203.0.113.10", dst="192.0.2.50") / TCP(sport=12345, dport=22)
    packet.time = 1_700_000_000.0
    event = packet_to_event(packet)
    assert event is not None
    assert event.source_ip == "203.0.113.10"
    assert event.destination_ip == "192.0.2.50"
    assert event.destination_port == 22
    assert event.protocol == "TCP"


def test_udp_packet_becomes_event():
    packet = IP(src="192.0.2.10", dst="198.51.100.53") / UDP(sport=53000, dport=53)
    event = packet_to_event(packet)
    assert event is not None
    assert event.protocol == "UDP"
    assert event.destination_port == 53


def test_non_ip_packet_is_ignored():
    assert packet_to_event(Ether()) is None
