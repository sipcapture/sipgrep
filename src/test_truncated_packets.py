#!/usr/bin/env python3
"""Regression tests for truncated and malformed packets (GHSA-f2j9-vf5c-gx3w).

Runs sipgrep on generated captures. Build sipgrep with
CFLAGS="-g -fsanitize=address" LDFLAGS=-fsanitize=address, then run:

    python3 src/test_truncated_packets.py src/sipgrep
"""
import os
import struct
import subprocess
import sys
import tempfile

ETH = bytes(12) + b"\x08\x00"


def ip4(proto, payload, src=(10, 0, 0, 1), off=0):
    return struct.pack(">BBHHHBBH", 0x45, 0, 20 + len(payload), 1, off, 64, proto, 0) \
        + bytes(src) + bytes((10, 0, 0, 2)) + payload


def udp(payload):
    return struct.pack(">HHHH", 40000, 5060, 8 + len(payload), 0) + payload


def tcp(payload, words=5):
    return struct.pack(">HHIIBBHHH", 40000, 5060, 1, 1, words << 4, 0x18, 1000, 0, 0) + payload


MSG = b"INVITE sip:a@b SIP/2.0\r\nCall-ID: 1\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"
BIG = udp(MSG[:-2] + b"X: " + b"z" * 2000 + b"\r\n\r\n")

CASES = {
    # the advisory: data offset of 60 bytes, 20 captured
    "tcp data offset": [ETH + ip4(6, tcp(b"", 15)) + bytes(6)] * 600,
    "tcp header cut": [ETH + ip4(6, tcp(b"")[:10])] * 50,
    "tcp without payload": [ETH + ip4(6, tcp(b""))] * 50,
    "udp header cut": [ETH + ip4(17, udp(b"")[:4])] * 50,
    "udp without payload": [ETH + ip4(17, udp(b""))] * 50,
    "ip header length": [ETH + b"\x4f" + ip4(17, udp(b""))[1:]] * 50,
    # payloads that end where the parsers do not expect it
    "no end of line": [ETH + ip4(17, udp(b"INVITE sip:a SIP/2.0"))],
    "no end of headers": [ETH + ip4(17, udp(MSG[:-4]))],
    "short reply": [ETH + ip4(17, udp(b"SIP/2.0 \r\n"))],
    "short cseq": [ETH + ip4(17, udp(b"INVITE sip:a@b SIP/2.0\r\nCSeq: 1\r\n"))],
    "no tag": [ETH + ip4(17, udp(b"INVITE sip:a@b SIP/2.0\r\nCall-ID: 1\r\nX: " + b"y" * 90
                                 + b"\r\nFrom: <sip:abcdefghijklmnopq>\r\n\r\n"))],
    "two messages": [ETH + ip4(17, udp(MSG + MSG.replace(b"ID: 1", b"ID: 2")))],
    # 129.0.0.0/8 was taken for a VLAN tag after reassembly
    "source 129.0.0.1": [ETH + ip4(17, udp(MSG), src=(129, 0, 0, 1))],
    # -O wrote the reassembled length from the last fragment
    "fragments": [ETH + ip4(17, BIG[:1480], off=0x2000), ETH + ip4(17, BIG[1480:], off=185)],
}


def main():
    sipgrep = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else "src/sipgrep")
    env = dict(os.environ, ASAN_OPTIONS="detect_leaks=0")
    failures = 0
    with tempfile.TemporaryDirectory() as tmp:
        pcap, out = os.path.join(tmp, "in.pcap"), os.path.join(tmp, "out.pcap")
        for name, frames in CASES.items():
            with open(pcap, "wb") as f:
                f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
                for i, frame in enumerate(frames):
                    f.write(struct.pack("<IIII", 0, i, len(frame), len(frame)) + frame)
            for mode in ([], ["-C"], ["-m"], ["-a"], ["-G"], ["-O", out], ["-C", "nomatch"]):
                try:
                    r = subprocess.run([sipgrep, "-I", pcap] + mode, env=env, timeout=10,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                    bad = r.returncode < 0 or b"AddressSanitizer" in r.stderr
                except subprocess.TimeoutExpired:
                    bad = True  # endless loop
                if bad:
                    failures += 1
                    print("FAIL: %s %s" % (name, " ".join(mode)))
    print("%d failures" % failures)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
