#!/usr/bin/env python3
"""Packet-shape guard for the owned classic-netdb callback-order differential."""
from __future__ import annotations

import importlib.util
import struct
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SERVER_PATH = ROOT / "compat/resolver-network/dns_server.py"


def server_module():
    spec = importlib.util.spec_from_file_location("owned_record_order_dns", SERVER_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def query(name: str, qtype: int) -> bytes:
    labels = b"".join(bytes([len(label)]) + label.encode() for label in name.rstrip(".").split(".")) + b"\0"
    return struct.pack("!HHHHHH", 0x5411, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", qtype, 1)


def answers(packet: bytes) -> list[tuple[int, bytes]]:
    cursor = 12
    while packet[cursor]:
        cursor += packet[cursor] + 1
    cursor += 5
    count = struct.unpack_from("!H", packet, 6)[0]
    records = []
    for _ in range(count):
        assert packet[cursor:cursor + 2] == b"\xc0\x0c"
        rrtype, _class, _ttl, length = struct.unpack_from("!HHIH", packet, cursor + 2)
        cursor += 12
        records.append((rrtype, packet[cursor:cursor + length]))
        cursor += length
    assert cursor == len(packet), "the callback regression must be complete DNS framing"
    return records


def complete_prefix(
    packet: bytes, answers_count: int, authority_count: int = 0,
    additional_count: int = 0, complete_count: int | None = None,
) -> tuple[list[tuple[int, bytes]], bytes]:
    """Read the complete callback prefix and retain the deliberately short tail."""
    assert packet[2] & 2 == 0, "physical prefix packets do not select TCP by TC"
    assert struct.unpack_from("!H", packet, 6)[0] == answers_count
    assert struct.unpack_from("!H", packet, 8)[0] == authority_count
    assert struct.unpack_from("!H", packet, 10)[0] == additional_count
    cursor = 12
    while packet[cursor]:
        cursor += packet[cursor] + 1
    cursor += 5
    records = []
    for _ in range(answers_count - 1 if complete_count is None else complete_count):
        assert packet[cursor:cursor + 2] == b"\xc0\x0c"
        rrtype, _class, _ttl, length = struct.unpack_from("!HHIH", packet, cursor + 2)
        cursor += 12
        records.append((rrtype, packet[cursor:cursor + length]))
        cursor += length
    return records, packet[cursor:]


class OwnedNetdbRecordOrderTests(unittest.TestCase):
    def test_selected_address_length_is_complete_but_stops_before_late_cname(self):
        server = server_module()
        for name, qtype, expected in (
            ("order-after.example.test.", 1, 4),
            ("order-aaaa.example.test.", 28, 16),
        ):
            with self.subTest(name=name):
                records = answers(server.encode_answer(query(name, qtype), 0x5411, name, qtype))
                self.assertEqual([(kind, len(value)) for kind, value in records],
                                 [(qtype, expected), (qtype, expected + 1), (5, 19)])

    def test_cname_and_address_cap_records_preserve_the_source_callback_order(self):
        server = server_module()
        before = answers(server.encode_answer(query("order-before.example.test.", 1), 0x5411,
                                              "order-before.example.test.", 1))
        self.assertEqual([(kind, len(value)) for kind, value in before],
                         [(5, 20), (1, 4), (1, 5), (5, 19)])
        capped = answers(server.encode_answer(query("order-cap.example.test.", 1), 0x5411,
                                              "order-cap.example.test.", 1))
        self.assertEqual(len(capped), 50)
        self.assertEqual([(kind, len(value)) for kind, value in capped[-2:]], [(1, 5), (5, 18)])

    def test_physically_incomplete_late_rrs_leave_a_complete_source_callback_prefix(self):
        server = server_module()
        cases = (
            ("prefix-a.example.test.", 1, "callback-prefix-answer", 3, 0, 0, 2, [(5, 20), (1, 4)], b"\xc0"),
            ("prefix-aaaa.example.test.", 28, "callback-prefix-answer", 3, 0, 0, 2, [(5, 20), (28, 16)], b"\xc0"),
            ("prefix-authority.example.test.", 1, "callback-prefix-authority", 2, 1, 0, 2, [(5, 20), (1, 4)], b"\xc0"),
            ("prefix-rdata.example.test.", 1, "callback-prefix-rdata", 3, 0, 0, 2, [(5, 20), (1, 4)], b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc6"),
            ("prefix-additional.example.test.", 1, "callback-prefix-additional", 2, 0, 1, 2, [(5, 20), (1, 4)], b"\xc0"),
            ("prefix-empty.example.test.", 1, "callback-prefix-empty", 1, 0, 0, 0, [], b"\xc0"),
            ("47.100.51.198.in-addr.arpa.", 12, "callback-prefix-ptr", 2, 0, 0, 1, [(12, 23)], b"\xc0"),
        )
        for (name, qtype, expected_behavior, answer_count, authority_count,
             additional_count, complete_count, expected, tail) in cases:
            with self.subTest(name=name):
                self.assertEqual(server.RECORDS[(name, qtype)][0], expected_behavior)
                packet = server.encode_answer(query(name, qtype), 0x5411, name, qtype)
                records, actual_tail = complete_prefix(
                    packet, answer_count, authority_count, additional_count, complete_count,
                )
                self.assertEqual([(kind, len(value)) for kind, value in records], expected)
                self.assertEqual(actual_tail, tail)

    def test_tcp_prefix_uses_tc_only_for_the_udp_transition(self):
        server = server_module()
        request = query("prefix-tcp.example.test.", 1)
        udp = server.encode_answer(request, 0x5411, "prefix-tcp.example.test.", 1)
        self.assertNotEqual(udp[2] & 2, 0)
        tcp = server.encode_answer(request, 0x5411, "prefix-tcp.example.test.", 1, complete=True)
        records, tail = complete_prefix(tcp, 3)
        self.assertEqual([(kind, len(value)) for kind, value in records], [(5, 20), (1, 4)])
        self.assertEqual(tail, b"\xc0")

    def test_many_names_move_to_tcp_and_pass_the_udp_limit(self):
        server = server_module()
        name = "51.100.51.198.in-addr.arpa."
        request = query(name, 12)
        udp = server.encode_answer(request, 0x5411, name, 12)
        self.assertEqual((udp[2] & 2, udp[6:8]), (2, b"\0\0"))
        tcp = server.encode_answer(request, 0x5411, name, 12, complete=True)
        self.assertEqual((tcp[2] & 2, tcp[6:8]), (0, b"\0\x28"))
        self.assertGreater(len(tcp), 512)
        self.assertIn(b"n14", tcp[:494])
        self.assertEqual(tcp[494:496], b"\xc0\x0c", "the record after n14 crosses byte 512")

    def test_many_addresses_pass_the_forward_lookup_buffer(self):
        server = server_module()
        request = query("many.example.test.", 1)
        udp = server.encode_answer(request, 0x5411, "many.example.test.", 1)
        self.assertEqual((udp[2] & 2, udp[6:8]), (2, b"\0\0"))
        tcp = server.encode_answer(request, 0x5411, "many.example.test.", 1, complete=True)
        self.assertEqual((tcp[2] & 2, tcp[6:8]), (0, b"\x01\x90"))
        self.assertGreater(len(tcp), 4800)

    def test_selected_batch_keeps_bounded_prefix_before_msg_trunc_tcp_and_exact_echo(self):
        server = server_module()
        mixed = query("batch-mixed.example.test.", 1)
        packets = server.LoopbackDnsServer(None)._response_packets(
            mixed, "batch-mixed.example.test.", 1, 0x5411, "udp", "valid",
        )
        self.assertEqual(len(packets), 1)
        self.assertGreater(len(packets[0]), 4800)
        self.assertEqual(packets[0][2] & 2, 0)
        self.assertEqual(packets[0][0:2], mixed[0:2])
        self.assertEqual(packets[0][12:12 + len(server.question_section(mixed))],
                         server.question_section(mixed))
        wrong = query("wrong-association.example.test.", 1)
        packets = server.LoopbackDnsServer(None)._response_packets(
            wrong, "wrong-association.example.test.", 1, 0x5411, "udp", "valid",
        )
        self.assertEqual(len(packets), 2)
        question = server.question_section(wrong)
        self.assertEqual(packets[0][0:2], wrong[0:2])
        self.assertNotEqual(packets[0][12:12 + len(question)], question)
        self.assertEqual(packets[1][12:12 + len(question)], question)
        self.assertEqual(packets[0][-4:], b"\xcb\x00\x71\x32")
        self.assertEqual(packets[1][-4:], b"\xc6\x33\x64\x32")


if __name__ == "__main__":
    unittest.main()
