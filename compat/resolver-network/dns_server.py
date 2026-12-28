#!/usr/bin/env python3
"""A deterministic DNS server for the resolver/network differential harness.

The server binds only loopback addresses.  It has three logical endpoints:

* ``valid`` answers the fixture's A/AAAA/CNAME/NXDOMAIN/NODATA/search questions
  and emits a deterministic UDP-truncated/TCP-complete response, but drops
  ``fallback.example.test.`` to make nameserver fallback observable;
* ``drop`` receives and records queries but never replies; and
* ``fallback`` is a second valid endpoint used by the fallback contract.

Each endpoint has UDP and TCP listeners on a fixed loopback role address at
port 53: ``valid`` is ``127.0.0.1``, ``drop`` is ``127.0.0.2``, and
``fallback`` is ``127.0.0.3``.  The workload's direct IPv6 cases remain
independent socket coverage; resolver configuration intentionally uses only
these private IPv4 nameservers.  The protocol deliberately uses no third-party
DNS package or network service.
"""

from __future__ import annotations

import argparse
import json
import os
import selectors
import signal
import socket
import struct
import sys
import tempfile
import threading
from pathlib import Path


PROTOCOL_VERSION = "resolver-network-dns-v1"
DNS_PORT = 53
SPOOF_ADDRESS = "127.0.0.4"
ROLE_ADDRESSES = {
    "valid": "127.0.0.1",
    "drop": "127.0.0.2",
    "fallback": "127.0.0.3",
}
RECORDS: dict[tuple[str, int], tuple[str, bytes | None]] = {
    ("a.example.test.", 1): ("answer", socket.inet_aton("198.51.100.42")),
    ("aaaa.example.test.", 28): (
        "answer",
        socket.inet_pton(socket.AF_INET6, "2001:db8::42"),
    ),
    ("malformed.example.test.", 1): ("malformed-sequence", socket.inet_aton("198.51.100.43")),
    ("source-spoof.example.test.", 1): ("source-spoof-sequence", socket.inet_aton("198.51.100.53")),
    ("mixed-case.example.test.", 1): ("lowercase-question", socket.inet_aton("198.51.100.56")),
    ("alias.example.test.", 1): ("cname", socket.inet_aton("198.51.100.44")),
    ("chain.example.test.", 1): ("cname-chain", socket.inet_aton("198.51.100.54")),
    ("tc.example.test.", 1): ("tc-sequence", socket.inet_aton("198.51.100.45")),
    ("tc-failover.example.test.", 1): ("tc-sequence", socket.inet_aton("198.51.100.55")),
    ("fallback.example.test.", 1): ("answer", socket.inet_aton("198.51.100.18")),
    ("searchhost.search.test.", 1): ("answer", socket.inet_aton("198.51.100.17")),
    ("nxdomain.example.test.", 1): ("nxdomain", None),
    ("nodata.example.test.", 1): ("nodata", None),
    ("42.100.51.198.in-addr.arpa.", 12): ("answer", b"\x07reverse\x07example\x04test\x00"),
    ("2.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa.", 12): ("answer", b"\x08reverse6\x07example\x04test\x00"),
    ("stop.search.test.", 1): ("nodata", None),
    ("stop.", 1): ("answer", socket.inet_aton("192.0.2.90")),
    ("bare.", 1): ("answer", socket.inet_aton("192.0.2.91")),
    ("plain.test.search.test.", 1): ("answer", socket.inet_aton("192.0.2.92")),
    ("servfail.example.test.", 1): ("servfail", None),
    ("mixed-nx.example.test.", 28): ("timeout", None),
    ("mixed-timeout.example.test.", 1): ("timeout", None),
    ("mixed-search.search.test.", 28): ("timeout", None),
    ("mixed-search.", 1): ("answer", socket.inet_aton("192.0.2.93")),
    ("mixed-search.", 28): ("nodata", None),
    # The A answer remains withheld until the same UDP client has also sent
    # AAAA.  Musl's `name_from_dns` emits both questions through one
    # `__res_msend_rc` round; a sequential family transport reaches its
    # per-server timeout before it can send AAAA.
    ("batch.example.test.", 1): ("batch-a-hold", socket.inet_aton("198.51.100.48")),
    ("batch.example.test.", 28): (
        "batch-aaaa-release",
        socket.inet_pton(socket.AF_INET6, "2001:db8::48"),
    ),
    # The A datagram exceeds the selected 4800-byte C reply slot without TC.
    # A bounded copied prefix must still prove association before TCP, while
    # the AAAA response remains ordinary UDP in the same two-query batch.
    ("batch-mixed.example.test.", 1): ("batch-msgtrunc", socket.inet_aton("198.51.100.49")),
    ("batch-mixed.example.test.", 28): ("answer", socket.inet_pton(socket.AF_INET6, "2001:db8::49")),
    # The first same-ID reply mutates its echoed question and RDATA.  The
    # following valid reply is a positive control for the project exact-echo
    # association boundary, rather than merely an ID check.
    ("wrong-association.example.test.", 1): ("wrong-association", socket.inet_aton("198.51.100.50")),
    # All endpoints drop each selected family once, then answer the source
    # elapsed-loop retransmission under `attempts:2`.
    ("batch-retry.example.test.", 1): ("batch-retry", socket.inet_aton("198.51.100.51")),
    ("batch-retry.example.test.", 28): ("batch-retry", socket.inet_pton(socket.AF_INET6, "2001:db8::51")),
    ("refused.example.test.", 1): ("refused-fallback", socket.inet_aton("198.51.100.52")),
    ("order-after.example.test.", 1): ("callback-order-after", None),
    ("order-before.example.test.", 1): ("callback-order-before", None),
    ("order-empty.example.test.", 1): ("callback-order-empty", None),
    ("order-cap.example.test.", 1): ("callback-order-cap", None),
    ("order-aaaa.example.test.", 28): ("callback-order-after", None),
    ("prefix-a.example.test.", 1): ("callback-prefix-answer", None),
    ("prefix-aaaa.example.test.", 28): ("callback-prefix-answer", None),
    ("prefix-authority.example.test.", 1): ("callback-prefix-authority", None),
    ("prefix-rdata.example.test.", 1): ("callback-prefix-rdata", None),
    ("prefix-additional.example.test.", 1): ("callback-prefix-additional", None),
    ("prefix-empty.example.test.", 1): ("callback-prefix-empty", None),
    ("prefix-tcp.example.test.", 1): ("callback-prefix-tcp", None),
    ("47.100.51.198.in-addr.arpa.", 12): ("callback-prefix-ptr", None),
    # An address with 40 names. Its reply passes the 512-byte UDP limit, so
    # UDP carries TC and the names arrive over TCP.
    ("51.100.51.198.in-addr.arpa.", 12): ("tc-many-ptr", None),
    # 400 addresses pass the 4,800-byte buffer of a forward lookup.
    ("many.example.test.", 1): ("tc-many-a", None),
}

# UDP gets an empty TC reply for these; TCP gets the whole answer.
COMPLETE_OVER_TCP = ("tc-sequence", "callback-prefix-tcp", "tc-many-ptr", "tc-many-a")


def atomic_write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            os.fchmod(output.fileno(), 0o644)
            json.dump(value, output, indent=2, sort_keys=True)
            output.write("\n")
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary_path, path)
    finally:
        try:
            temporary_path.unlink()
        except FileNotFoundError:
            pass


def canonical_name(name: str) -> str:
    return name.rstrip(".").lower() + "."


def drops_query(role: str, name: str) -> bool:
    """Keep fallback observable even when a resolver chooses valid first."""
    return (role != "valid" and name == "source-spoof.example.test.") or role == "drop" or (
        role == "valid" and name in ("fallback.example.test.", "tc-failover.example.test.")
    )


def decode_name(packet: bytes, offset: int) -> tuple[str, int] | None:
    """Decode the question name, accepting compression only defensively."""
    labels: list[str] = []
    cursor = offset
    jumped = False
    end = offset
    seen: set[int] = set()
    for _ in range(128):
        if cursor >= len(packet):
            return None
        size = packet[cursor]
        cursor += 1
        if size == 0:
            if not jumped:
                end = cursor
            return ".".join(labels) + ".", end
        if size & 0xC0 == 0xC0:
            if cursor >= len(packet):
                return None
            pointer = ((size & 0x3F) << 8) | packet[cursor]
            cursor += 1
            if pointer in seen:
                return None
            seen.add(pointer)
            if not jumped:
                end = cursor
                jumped = True
            cursor = pointer
            continue
        if size > 63 or cursor + size > len(packet):
            return None
        try:
            labels.append(packet[cursor : cursor + size].decode("ascii").lower())
        except UnicodeDecodeError:
            return None
        cursor += size
        if not jumped:
            end = cursor
    return None


def parse_question(packet: bytes) -> tuple[int, str, int, int] | None:
    if len(packet) < 12:
        return None
    identifier, flags, questions = struct.unpack("!HHH", packet[:6])
    if questions < 1:
        return None
    decoded = decode_name(packet, 12)
    if decoded is None:
        return None
    name, offset = decoded
    if offset + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
    return identifier, canonical_name(name), qtype, qclass


def question_section(packet: bytes) -> bytes:
    """Return exactly the first DNS question, excluding EDNS/additional data."""
    decoded = decode_name(packet, 12)
    if decoded is None:
        raise ValueError("malformed DNS question")
    _, offset = decoded
    if offset + 4 > len(packet):
        raise ValueError("truncated DNS question")
    return packet[12 : offset + 4]


def answer_record(qtype: int, value: bytes) -> bytes:
    """Encode one answer owned by the fixture's original-question pointer."""
    return b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(value)) + value


def callback_order_answer(
    question_bytes: bytes, identifier: int, behavior: str, qtype: int
) -> bytes:
    """Emit complete RRs that exercise musl's ordered DNS callback boundary.

    The selected malformed A/AAAA record has a complete five/seventeen-byte
    RDATA body.  It therefore passes the shared transport's framing contract
    and reaches the owned lookup parser, where musl's callback rejects only
    the selected address length and stops before later records.
    """
    cname = lambda label: bytes([len(label)]) + label + b"\x07example\x04test\x00"
    valid = (socket.inet_aton("198.51.100.46") if qtype == 1
             else socket.inet_pton(socket.AF_INET6, "2001:db8::46"))
    malformed = valid + b"\xff"
    if behavior == "callback-order-after":
        answers = [answer_record(qtype, valid), answer_record(qtype, malformed),
                   answer_record(5, cname(b"late"))]
    elif behavior == "callback-order-before":
        answers = [answer_record(5, cname(b"early")), answer_record(qtype, valid),
                   answer_record(qtype, malformed), answer_record(5, cname(b"late"))]
    elif behavior == "callback-order-empty":
        answers = [answer_record(qtype, malformed), answer_record(qtype, valid),
                   answer_record(5, cname(b"late"))]
    elif behavior == "callback-order-cap":
        answers = [answer_record(qtype, bytes((192, 0, 2, index))) for index in range(1, 49)]
        answers.extend((answer_record(qtype, b"\x01\x02\x03\x04\xff"),
                        answer_record(5, cname(b"cap"))))
    else:
        raise ValueError(f"unknown callback-order behavior: {behavior}")
    return (struct.pack("!HHHHHH", identifier, 0x8180, 1, len(answers), 0, 0)
            + question_bytes + b"".join(answers))


def callback_prefix_answer(
    question_bytes: bytes, identifier: int, behavior: str, qtype: int
) -> bytes:
    """Emit musl-visible complete callback prefixes ending in one short RR.

    ``__dns_parse`` invokes callbacks for the complete answer prefix and then
    returns ``-1`` once the declared late record cannot fit.  The source
    lookup callers deliberately retain that prefix.  These are not the
    complete, wrong-RDLENGTH records used by ``callback_order_answer``.
    """
    cname = lambda label: bytes([len(label)]) + label + b"\x07example\x04test\x00"
    if behavior == "callback-prefix-empty":
        # The one declared answer has no complete callback before its owner
        # byte runs out. `res_send`/`res_query` still receive its header and
        # ANCOUNT=1; name lookup has no source callback and returns NODATA.
        return (struct.pack("!HHHHHH", identifier, 0x8180, 1, 1, 0, 0)
                + question_bytes + b"\xc0")
    if behavior == "callback-prefix-ptr":
        answers = [answer_record(12, cname(b"physical"))]
        trailing = b"\xc0"
        return (struct.pack("!HHHHHH", identifier, 0x8180, 1, 2, 0, 0)
                + question_bytes + b"".join(answers) + trailing)
    valid = (socket.inet_aton("198.51.100.47") if qtype == 1
             else socket.inet_pton(socket.AF_INET6, "2001:db8::47"))
    answers = [answer_record(5, cname(b"early")), answer_record(qtype, valid)]
    trailing = b"\xc0"
    if behavior == "callback-prefix-authority":
        return (struct.pack("!HHHHHH", identifier, 0x8180, 1, len(answers), 1, 0)
                + question_bytes + b"".join(answers) + trailing)
    if behavior == "callback-prefix-rdata":
        # A complete late owner/header declares four RDATA bytes, but only one
        # arrives. This is distinct from the owner-only tail above.
        short_rdata = (b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, 4)
                       + b"\xc6")
        return (struct.pack("!HHHHHH", identifier, 0x8180, 1, len(answers) + 1, 0, 0)
                + question_bytes + b"".join(answers) + short_rdata)
    if behavior == "callback-prefix-additional":
        # `__dns_parse` stops after answers. The shared strict transport still
        # frames this declared additional RR, while the source callback result
        # retains its complete answer prefix.
        return (struct.pack("!HHHHHH", identifier, 0x8180, 1, len(answers), 0, 1)
                + question_bytes + b"".join(answers) + trailing)
    if behavior in ("callback-prefix-answer", "callback-prefix-tcp"):
        return (struct.pack("!HHHHHH", identifier, 0x8180, 1, len(answers) + 1, 0, 0)
                + question_bytes + b"".join(answers) + trailing)
    raise ValueError(f"unknown callback-prefix behavior: {behavior}")


def encode_answer(
    question: bytes, identifier: int, name: str, qtype: int, complete: bool = False
) -> bytes:
    """Build a minimal DNS response using the original question verbatim."""
    question_bytes = question_section(question)
    behavior, value = RECORDS.get((name, qtype), ("nxdomain", None))
    if behavior == "nxdomain":
        flags = 0x8183  # response, recursion available, NXDOMAIN
        return struct.pack("!HHHHHH", identifier, flags, 1, 0, 0, 0) + question_bytes
    if behavior == "servfail":
        return struct.pack("!HHHHHH", identifier, 0x8182, 1, 0, 0, 0) + question_bytes
    if behavior == "nodata":
        flags = 0x8180  # response, recursion available, NOERROR/NODATA
        return struct.pack("!HHHHHH", identifier, flags, 1, 0, 0, 0) + question_bytes
    if behavior in COMPLETE_OVER_TCP and not complete:
        # UDP callers receive this packet and must retry the same query over
        # TCP.  TCP callers use the complete answer below.
        flags = 0x8380  # response, recursion available, truncation, NOERROR
        return struct.pack("!HHHHHH", identifier, flags, 1, 0, 0, 0) + question_bytes
    if behavior == "tc-many-ptr":
        answers = [answer_record(12, b"\x03n%02d\x07example\x04test\x00" % index) for index in range(40)]
        return struct.pack("!HHHHHH", identifier, 0x8180, 1, len(answers), 0, 0) + question_bytes + b"".join(answers)
    if behavior == "tc-many-a":
        answers = [answer_record(1, bytes((198, 51, 101 + index // 200, 1 + index % 200))) for index in range(400)]
        return struct.pack("!HHHHHH", identifier, 0x8180, 1, len(answers), 0, 0) + question_bytes + b"".join(answers)
    if behavior.startswith("callback-order-"):
        return callback_order_answer(question_bytes, identifier, behavior, qtype)
    if behavior.startswith("callback-prefix-"):
        return callback_prefix_answer(question_bytes, identifier, behavior, qtype)
    if value is None:
        raise ValueError("answer record has no value")
    flags = 0x8180
    if behavior == "cname":
        target = b"\x06target\x07example\x04test\x00"
        answer_start = 12 + len(question_bytes)
        cname = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 60, len(target)) + target
        target_offset = answer_start + 12
        address_owner = struct.pack("!H", 0xC000 | target_offset)
        address = address_owner + struct.pack("!HHIH", qtype, 1, 60, len(value)) + value
        return struct.pack("!HHHHHH", identifier, flags, 1, 2, 0, 0) + question_bytes + cname + address
    if behavior == "cname-chain":
        middle = b"\x06middle\x07example\x04test\x00"
        final = b"\x05final\x07example\x04test\x00"
        first = answer_record(5, middle)
        second = middle + struct.pack("!HHIH", 5, 1, 60, len(final)) + final
        address = final + struct.pack("!HHIH", qtype, 1, 60, len(value)) + value
        return struct.pack("!HHHHHH", identifier, flags, 1, 3, 0, 0) + question_bytes + first + second + address
    answer = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(value)) + value
    return struct.pack("!HHHHHH", identifier, flags, 1, 1, 0, 0) + question_bytes + answer


class LoopbackDnsServer:
    def __init__(self, events_path: Path | None) -> None:
        self.events_path = events_path
        self.selector = selectors.DefaultSelector()
        self.stop_event = threading.Event()
        self.events: list[dict[str, object]] = []
        self.events_lock = threading.Lock()
        self.sockets: list[socket.socket] = []
        self.spoof_socket: socket.socket | None = None
        self.endpoints: dict[str, dict[str, object]] = {}
        self.held_batch_a: dict[tuple[str, tuple[str, int]], tuple[bytes, int, str, int]] = {}
        self.batch_retries: dict[tuple[str, tuple[str, int], str, int], int] = {}
        self.tc_failover_drops: dict[tuple[str, tuple[str, int], bytes], set[str]] = {}
        self.held_tc_failover: dict[
            tuple[str, tuple[str, int], bytes],
            list[tuple[socket.socket, dict[str, object], list[bytes]]],
        ] = {}

    def _record(self, event: dict[str, object]) -> None:
        with self.events_lock:
            self.events.append(event)

    def _release_tc_failover(self, key: tuple[str, tuple[str, int], bytes]) -> None:
        # Independent UDP sockets can receive a broadcast in any order. Hold
        # the truncated reply until both other routes have actually observed
        # this client's exact request, so TCP starts after those causal drops.
        if self.tc_failover_drops.get(key) != {"valid", "drop"}:
            return
        for sock, event, responses in self.held_tc_failover.pop(key, []):
            self._record(event)
            for response in responses:
                try:
                    sock.sendto(response, key[1])
                except OSError:
                    return

    def _bind_endpoint(self, role: str) -> None:
        address = ROLE_ADDRESSES[role]
        udp4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp4.bind((address, DNS_PORT))
        tcp4 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp4.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp4.bind((address, DNS_PORT))
        tcp4.listen(16)
        for sock in (udp4, tcp4):
            sock.setblocking(False)
            self.sockets.append(sock)
        endpoint = {
            "port": DNS_PORT,
            "ipv4": address,
            "udp4_port": DNS_PORT,
            "tcp4_port": DNS_PORT,
        }
        self.endpoints[role] = endpoint
        self.selector.register(udp4, selectors.EVENT_READ, (role, "ipv4", "udp"))
        self.selector.register(tcp4, selectors.EVENT_READ, (role, "ipv4", "tcp"))

    def start(self) -> None:
        for role in ("valid", "drop", "fallback"):
            self._bind_endpoint(role)
        self.spoof_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.spoof_socket.bind((SPOOF_ADDRESS, DNS_PORT))
        self.sockets.append(self.spoof_socket)
        ready = {
            "schema_version": 1,
            "protocol": PROTOCOL_VERSION,
            "endpoints": self.endpoints,
        }
        print(json.dumps(ready, sort_keys=True), flush=True)

    def _response_packets(
        self, packet: bytes, name: str, qtype: int, identifier: int, transport: str, role: str
    ) -> list[bytes]:
        behavior, _ = RECORDS.get((name, qtype), ("nxdomain", None))
        if behavior == "timeout":
            return []
        valid = encode_answer(
            packet, identifier, name, qtype,
            complete=behavior in COMPLETE_OVER_TCP and transport == "tcp",
        )
        if behavior == "malformed-sequence":
            # Three datagrams in one receive order: a short malformed packet,
            # a syntactically valid answer with the wrong ID, then the answer
            # matching the request ID.  No sleeps or randomness are involved.
            wrong = encode_answer(packet, (identifier + 1) & 0xFFFF, name, qtype)
            return [b"\x00\x01\x80", wrong, valid]
        if behavior == "wrong-association":
            wrong = bytearray(valid)
            # DNS class is part of the exact echoed question.  Its changed
            # RDATA makes acceptance observable if a transport validates ID
            # alone and ignores the later source-associated response.
            question = question_section(packet)
            wrong[12 + len(question) - 1] = 2
            wrong[-4:] = socket.inet_aton("203.0.113.50")
            return [bytes(wrong), valid]
        if behavior == "lowercase-question":
            # Names ignore case, and some servers echo the question in their
            # own.  Its type and class stay exact.
            name_end = 12 + len(question_section(packet)) - 4
            return [valid[:12] + valid[12:name_end].lower() + valid[name_end:]]
        if behavior == "batch-msgtrunc" and transport == "udp":
            return [valid + b"\0" * 5000]
        if behavior == "refused-fallback" and role == "valid":
            return [struct.pack("!HHHHHH", identifier, 0x8185, 1, 0, 0, 0) + question_section(packet)]
        return [valid]

    def _batch_packets(
        self, role: str, peer: tuple[str, int], packet: bytes, identifier: int,
        name: str, qtype: int,
    ) -> list[bytes] | None:
        """Hold A until AAAA proves both family questions share one UDP round."""
        if name != "batch.example.test." or qtype not in (1, 28):
            return None
        key = (role, peer)
        if qtype == 1:
            self.held_batch_a[key] = (packet, identifier, name, qtype)
            return []
        held = self.held_batch_a.pop(key, None)
        if held is None:
            return []
        held_packet, held_identifier, held_name, held_type = held
        return [
            encode_answer(held_packet, held_identifier, held_name, held_type),
            encode_answer(packet, identifier, name, qtype),
        ]

    def _retry_packets(
        self, role: str, peer: tuple[str, int], packet: bytes, identifier: int,
        name: str, qtype: int,
    ) -> list[bytes] | None:
        if name != "batch-retry.example.test." or qtype not in (1, 28):
            return None
        key = (role, peer, name, qtype)
        count = self.batch_retries.get(key, 0)
        self.batch_retries[key] = count + 1
        if count == 0:
            return []
        return [encode_answer(packet, identifier, name, qtype)]

    def _handle_datagram(self, sock: socket.socket, role: str, family: str) -> None:
        try:
            packet, peer = sock.recvfrom(65535)
        except OSError:
            return
        question = parse_question(packet)
        if question is None:
            self._record({"role": role, "family": family, "transport": "udp", "action": "malformed-query"})
            return
        identifier, name, qtype, qclass = question
        event: dict[str, object] = {
            "role": role,
            "family": family,
            "transport": "udp",
            "name": name,
            "qtype": qtype,
            "qclass": qclass,
            "identifier": identifier,
        }
        batch = self._batch_packets(role, peer, packet, identifier, name, qtype)
        if batch is not None:
            event["action"] = "batch-held-a" if qtype == 1 else "batch-release"
            self._record(event)
            for response in batch:
                try:
                    sock.sendto(response, peer)
                except OSError:
                    return
            return
        retry = self._retry_packets(role, peer, packet, identifier, name, qtype)
        if retry is not None:
            event["action"] = "batch-retry-hold" if not retry else "batch-retry-answer"
            self._record(event)
            for response in retry:
                try:
                    sock.sendto(response, peer)
                except OSError:
                    return
            return
        if drops_query(role, name):
            event["action"] = "drop"
            if role == "valid":
                event["drop_reason"] = "fallback"
            if name == "tc-failover.example.test.":
                event["request_hex"] = packet.hex()
                event["response_hex"] = None
            self._record(event)
            if name == "tc-failover.example.test.":
                key = (family, peer, packet)
                self.tc_failover_drops.setdefault(key, set()).add(role)
                self._release_tc_failover(key)
            return
        behavior, _ = RECORDS.get((name, qtype), ("nxdomain", None))
        if behavior == "source-spoof-sequence" and role == "valid":
            valid = encode_answer(packet, identifier, name, qtype)
            forged = bytearray(valid)
            forged[-4:] = socket.inet_aton("203.0.113.53")
            try:
                assert self.spoof_socket is not None
                self.spoof_socket.sendto(forged, peer)
                sock.sendto(valid, peer)
            except OSError:
                return
            event.update({"action": behavior, "forged_source": SPOOF_ADDRESS,
                          "valid_source": ROLE_ADDRESSES["valid"]})
            self._record(event)
            return
        event["action"] = behavior
        responses = self._response_packets(packet, name, qtype, identifier, "udp", role)
        if name == "tc-failover.example.test.":
            event["request_hex"] = packet.hex()
            event["response_hex"] = responses[0].hex() if len(responses) == 1 else None
            key = (family, peer, packet)
            self.held_tc_failover.setdefault(key, []).append((sock, event, responses))
            self._release_tc_failover(key)
            return
        self._record(event)
        for response in responses:
            try:
                sock.sendto(response, peer)
            except OSError:
                return

    def _serve_tcp_connection(self, connection: socket.socket, role: str, family: str) -> None:
        try:
            header = self._recv_exact(connection, 2)
            if header is None:
                return
            length = struct.unpack("!H", header)[0]
            packet = self._recv_exact(connection, length)
            if packet is None:
                return
            question = parse_question(packet)
            if question is None:
                self._record({"role": role, "family": family, "transport": "tcp", "action": "malformed-query"})
                return
            identifier, name, qtype, qclass = question
            event: dict[str, object] = {
                "role": role,
                "family": family,
                "transport": "tcp",
                "name": name,
                "qtype": qtype,
                "qclass": qclass,
            }
            if drops_query(role, name):
                event["action"] = "drop"
                if role == "valid":
                    event["drop_reason"] = "fallback"
                if name == "tc-failover.example.test.":
                    event["request_hex"] = packet.hex()
                    event["response_hex"] = None
                self._record(event)
                return
            behavior, _ = RECORDS.get((name, qtype), ("nxdomain", None))
            event["action"] = "answer" if behavior == "tc-sequence" else behavior
            responses = self._response_packets(packet, name, qtype, identifier, "tcp", role)
            if name == "tc-failover.example.test.":
                event["request_hex"] = packet.hex()
                event["response_hex"] = responses[0].hex() if len(responses) == 1 else None
            self._record(event)
            for response in responses:
                connection.sendall(struct.pack("!H", len(response)) + response)
        except OSError:
            return
        finally:
            connection.close()

    @staticmethod
    def _recv_exact(connection: socket.socket, length: int) -> bytes | None:
        result = bytearray()
        while len(result) < length:
            chunk = connection.recv(length - len(result))
            if not chunk:
                return None
            result.extend(chunk)
        return bytes(result)

    def run(self) -> None:
        self.start()
        try:
            while not self.stop_event.is_set():
                for key, _ in self.selector.select(timeout=0.1):
                    sock = key.fileobj
                    role, family, transport = key.data
                    if transport == "udp":
                        self._handle_datagram(sock, role, family)
                    else:
                        try:
                            connection, _ = sock.accept()
                            connection.settimeout(2.0)
                        except OSError:
                            continue
                        thread = threading.Thread(
                            target=self._serve_tcp_connection,
                            args=(connection, role, family),
                            daemon=True,
                        )
                        thread.start()
        finally:
            for sock in self.sockets:
                try:
                    self.selector.unregister(sock)
                except (KeyError, ValueError):
                    pass
                sock.close()
            self.selector.close()
            if self.events_path is not None:
                with self.events_lock:
                    events = list(self.events)
                atomic_write_json(self.events_path, {"schema_version": 1, "events": events})


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--events", type=Path, required=True, help="atomic event-log destination")
    args = parser.parse_args()
    server = LoopbackDnsServer(args.events)

    def stop(_signum: int, _frame: object) -> None:
        server.stop_event.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    try:
        server.run()
    except OSError as error:
        print(f"dns-server: setup failed: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
