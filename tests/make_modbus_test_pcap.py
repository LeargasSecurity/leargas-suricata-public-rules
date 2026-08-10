#!/usr/bin/env python3
"""Build a dependency-free test pcap for the Léargas OT Modbus detections.

Writes /tmp/modbus-test.pcap (or arg1): a full TCP handshake to :502 then two
malicious Modbus requests:
  (1) oversized MBAP length = 320  (> 254)  -> anomaly + CVE-2017-16740 primitive
  (2) FC03 read holding registers, quantity = 300 (> 125) -> CVE-2021-22659
No scapy required; Ethernet/IPv4/TCP framed by hand with correct checksums.
"""
import struct
import sys
import time

CLI, SRV = "192.168.50.10", "10.14.5.212"
SP, DP = 51000, 502
MAC_C = bytes.fromhex("020000000010")
MAC_S = bytes.fromhex("020000000502")


def ip2b(s):
    return bytes(int(x) for x in s.split("."))


def csum(data):
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f">{len(data)//2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def tcp_seg(src, dst, sport, dport, seq, ack, flags, payload=b""):
    off_flags = (5 << 12) | flags
    hdr = struct.pack(">HHIIHHHH", sport, dport, seq, ack, off_flags, 8192, 0, 0)
    pseudo = ip2b(src) + ip2b(dst) + struct.pack(">BBH", 0, 6, len(hdr) + len(payload))
    c = csum(pseudo + hdr + payload)
    hdr = hdr[:16] + struct.pack(">H", c) + hdr[18:]
    return hdr + payload


def ip_pkt(src, dst, payload):
    total = 20 + len(payload)
    hdr = struct.pack(">BBHHHBBH", 0x45, 0, total, 0, 0x4000, 64, 6, 0) + ip2b(src) + ip2b(dst)
    hdr = hdr[:10] + struct.pack(">H", csum(hdr)) + hdr[12:]
    return hdr + payload


def eth(dmac, smac, payload):
    return dmac + smac + b"\x08\x00" + payload


frames = []


def add(smac, dmac, src, dst, sport, dport, seq, ack, flags, payload=b""):
    frames.append(eth(dmac, smac, ip_pkt(src, dst, tcp_seg(src, dst, sport, dport, seq, ack, flags, payload))))


ISN_C, ISN_S = 1000, 5000
add(MAC_C, MAC_S, CLI, SRV, SP, DP, ISN_C, 0, 0x02)                 # SYN
add(MAC_S, MAC_C, SRV, CLI, DP, SP, ISN_S, ISN_C + 1, 0x12)         # SYN-ACK
add(MAC_C, MAC_S, CLI, SRV, SP, DP, ISN_C + 1, ISN_S + 1, 0x10)     # ACK

seq = ISN_C + 1
# (1) oversized MBAP length 320: TID=1 PID=0 LEN=320 UID=0 FC=03 addr=0 qty=0x0140
req1 = struct.pack(">HHHB", 1, 0, 320, 0) + struct.pack(">BHH", 3, 0, 0x0140)
add(MAC_C, MAC_S, CLI, SRV, SP, DP, seq, ISN_S + 1, 0x18, req1)     # PSH-ACK
seq += len(req1)
# (2) FC03 quantity=300: LEN=6 UID=0 FC=03 addr=0 qty=300
req2 = struct.pack(">HHHB", 2, 0, 6, 0) + struct.pack(">BHH", 3, 0, 300)
add(MAC_C, MAC_S, CLI, SRV, SP, DP, seq, ISN_S + 1, 0x18, req2)

# Second, ISOLATED flow (new src port) carrying ONLY the well-formed oversized-quantity
# request. Needed because the oversized ADU above desyncs Zeek's Modbus parser and
# swallows the following request; a clean flow proves the quantity detection path.
SP2, ISN_C2, ISN_S2 = 51001, 2000, 6000
add(MAC_C, MAC_S, CLI, SRV, SP2, DP, ISN_C2, 0, 0x02)              # SYN
add(MAC_S, MAC_C, SRV, CLI, DP, SP2, ISN_S2, ISN_C2 + 1, 0x12)    # SYN-ACK
add(MAC_C, MAC_S, CLI, SRV, SP2, DP, ISN_C2 + 1, ISN_S2 + 1, 0x10)  # ACK
req3 = struct.pack(">HHHB", 3, 0, 6, 0) + struct.pack(">BHH", 3, 0, 300)
add(MAC_C, MAC_S, CLI, SRV, SP2, DP, ISN_C2 + 1, ISN_S2 + 1, 0x18, req3)

out = sys.argv[1] if len(sys.argv) > 1 else "/tmp/modbus-test.pcap"
with open(out, "wb") as f:
    f.write(struct.pack(">IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))  # pcap global header (Ethernet)
    ts = int(time.time())
    for i, fr in enumerate(frames):
        f.write(struct.pack(">IIII", ts, i * 1000, len(fr), len(fr)) + fr)
print(f"wrote {out} with {len(frames)} frames (oversized len=320, and FC03 qty=300)")
