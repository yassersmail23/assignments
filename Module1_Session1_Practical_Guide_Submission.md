# Module 1 · Session 1 — Practical Guide Submission

## Encapsulation, Forwarding and the Byte-Level Frame

**Name:** Yasser Mohamed Ismail

**Date:** 26 November 2026

> **Run environment.** Every run below was made as the user `yasser` in a GitHub Codespace (Ubuntu 24.04, Python 3.14) standing in for the Kali VM, in `~/cyberlabs/Module1-Network-Attacks-and-Defense/Session1` with its `.venv`. Prompts are shortened to `(.venv) $`. See **AI Assistance** at the end.

**Generated files:**

```text
(.venv) $ python3 make_ref_frame.py
[+] ref_frame.bin        59 bytes
[+] ref_frame_padded.bin 60 bytes (padded to the 60-byte minimum)
[*] Read them with:  hexdump -C ref_frame.bin
(.venv) $ python3 make_warmup_frame.py
[+] warmup_frame.bin written
[*] Read it with:  hexdump -C warmup_frame.bin
```

---

## Warm-Up: Reading the Bytes Before Parsing Them

```text
(.venv) $ hexdump -C warmup_frame.bin
00000000  08 00 27 6d 2e 19 08 00  27 12 34 56 08 00 45 00  |..'m....'.4V..E.|
00000010  00 50 4d 21 40 00 40 06  d9 6a 0a 00 00 04 0a 00  |.PM!@.@..j......|
00000020  00 19 c2 45 00 19 6e 1a  03 b2 2f 7c 9d 41 b0 18  |...E..n.../|.A..|
00000030  fa f0 f8 9b 00 00 01 01  05 0a 2f 7c 9d 81 2f 7c  |........../|../||
00000040  9d b1 01 01 08 0a 00 13  a8 f2 0a 41 c7 e0 48 45  |...........A..HE|
00000050  4c 4f 20 6c 61 62 2e 6c  6f 63 61 6c 0d 0a        |LO lab.local..|
0000005e
```

1. Ethernet's header is 14 bytes.
   - **1a.** Offset **13** (`0x0d`) holds its last byte.
   - **1b.** The next header starts at offset **14** (`0x0e`).
2. The two bytes that are not addresses.
   - **2a.** Offsets **12–13**, reading **`08 00`**.
   - **2b.** It names what the frame carries, so the receiver knows how to read the next bytes: the EtherType, and `0x0800` means IPv4.
3. The byte at offset 14 reads `45`.
   - **3a.** Low digit 5 → 5 × 4 = **20 bytes**.
   - **3b.** Offset **34** (14 + 20).
4. IPv4's total length at offsets 16–17.
   - **4a.** `00 50` = **80** bytes.
   - **4b.** 14 + 80 = offset **94**.
   - **4c.** Yes: `0x5e` = 94, the file's size, so nothing trails the packet.
5. TCP's header length.
   - **5a.** Byte 46 reads `b0`: high digit `b` = 11 words → **44 bytes** (20 + 24 bytes of options).
   - **5b.** 34 + 44 = offset **78** (`0x4e`).
   - **5c.** Both lengths are read from the headers, and either can change: IPv4 options make IHL bigger than 5, and TCP options (as here) make the data offset bigger than 5. A hard-coded 54 would land 24 bytes early in this very frame, inside the TCP options.
6. The ASCII column at offset 78.
   - **6a.** `HELO lab.local` followed by `\r\n` (`0d 0a`): an SMTP greeting, the mail client introducing itself to the server on port 25 (`00 19`).
   - **6b.** The application would have to encrypt its data (for example SMTP with STARTTLS/TLS): the headers would still be readable, but the payload bytes would be ciphertext.

---

## Exercise 1: Build the Frame From the Inside Out

```python
#!/usr/bin/env python3
# @starter build_frame.py
"""build_frame.py — build the reference frame inside-out with struct.pack.

Three packs and a concatenation produce the 59 bytes on the wire:

    payload  ->  + TCP  ->  + IPv4  ->  + Ethernet

Each header is one struct.pack with that header's format string. The leading
'!' on every format string means network byte order (big-endian) — the wire's
law, not your CPU's habit.
"""
import struct

# --- the values that go in each field ----------------------------------------
DST_MAC = bytes.fromhex("080027abcdef")   # 08:00:27:ab:cd:ef
SRC_MAC = bytes.fromhex("080027123456")   # 08:00:27:12:34:56
ETHERTYPE_IPV4 = 0x0800                   # "inside me: IPv4"

SRC_IP = bytes([10, 0, 0, 4])
DST_IP = bytes([10, 0, 2, 5])
PROTO_TCP = 6                             # "inside me: TCP"
IP_CHECKSUM = 0x087D                      # given here, computed in Exercise 3

SRC_PORT, DST_PORT = 50000, 80
SEQ, ACK = 0x001A2B3C, 0x00E5F6A7
FLAGS = 0x18                              # PSH + ACK
WINDOW = 0xFFFF
TCP_CHECKSUM = 0x6F69                     # covers a pseudo-header, beyond this session

PAYLOAD = b"hello"


def build():
    # --- innermost first: TCP over the payload -------------------------------
    data_offset = (5 << 4)
    tcp = struct.pack("!HHLLBBHHH", SRC_PORT, DST_PORT, SEQ, ACK,
                      data_offset, FLAGS, WINDOW, TCP_CHECKSUM, 0)

    # --- wrap that in IPv4 ---------------------------------------------------
    version_ihl = (4 << 4) | 5
    total_length = 20 + len(tcp) + len(PAYLOAD)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        version_ihl, 0x00,                 # version/IHL, DSCP and ECN
        total_length,                      # this header + everything it carries
        0x1C46, 0x4000,                    # identification, flags (DF) + offset
        64, PROTO_TCP,                     # time to live, next-layer pointer
        IP_CHECKSUM,                       # header checksum
        SRC_IP, DST_IP,                    # '4s' = four raw bytes, not a number
    )

    # --- and Ethernet around all of it ---------------------------------------
    eth = struct.pack("!6s6sH", DST_MAC, SRC_MAC, ETHERTYPE_IPV4)

    return eth + ip + tcp + PAYLOAD


def main():
    frame = build()
    print(f"[*] built {len(frame)} bytes")
    print(f"    {frame.hex(' ')}")

    with open("built_frame.bin", "wb") as fh:
        fh.write(frame)

    # The proof: byte-for-byte against the frame the card handed up.
    with open("ref_frame.bin", "rb") as fh:
        reference = fh.read()
    if frame == reference:
        print("[+] MATCH: built_frame.bin is byte-for-byte identical to ref_frame.bin")
    else:
        print("[!] MISMATCH — first differing offset:")
        for i, (a, b) in enumerate(zip(frame, reference)):
            if a != b:
                print(f"    offset {i}: built {a:#04x} != reference {b:#04x}")
                break


if __name__ == "__main__":
    main()
```

```text
(.venv) $ python3 build_frame.py
[*] built 59 bytes
    08 00 27 ab cd ef 08 00 27 12 34 56 08 00 45 00 00 2d 1c 46 40 00 40 06 08 7d 0a 00 00 04 0a 00 02 05 c3 50 00 50 00 1a 2b 3c 00 e5 f6 a7 50 18 ff ff 6f 69 00 00 68 65 6c 6c 6f
[+] MATCH: built_frame.bin is byte-for-byte identical to ref_frame.bin
(.venv) $ cmp built_frame.bin ref_frame.bin && echo "IDENTICAL"
IDENTICAL
(.venv) $ hexdump -C built_frame.bin
00000000  08 00 27 ab cd ef 08 00  27 12 34 56 08 00 45 00  |..'.....'.4V..E.|
00000010  00 2d 1c 46 40 00 40 06  08 7d 0a 00 00 04 0a 00  |.-.F@.@..}......|
00000020  02 05 c3 50 00 50 00 1a  2b 3c 00 e5 f6 a7 50 18  |...P.P..+<....P.|
00000030  ff ff 6f 69 00 00 68 65  6c 6c 6f                 |..oi..hello|
0000003b
```

![ex1-build](screenshots/ex1-build.png)

**Notes for the Exercise 1 questions**

- TCP is packed first, `'!HHLLBBHHH'` = 2+2+4+4+1+1+2+2+2 = 20 bytes; IPv4 `'!BBHHHBBH4s4s'` = 20 bytes; Ethernet `'!6s6sH'` = 14 bytes; payload 5 bytes: 59 in all.
- `version_ihl = (4 << 4) | 5 = 0x45`; `total_length = 20 + 20 + 5 = 45` (`00 2d`).
- Every wrap is prepended, so the frame is `eth + ip + tcp + PAYLOAD` in wire order. `cmp` printed nothing and `IDENTICAL`: the build is byte for byte the reference frame.

---

## Exercise 2: Parse the Frame From the Outside In

```python
#!/usr/bin/env python3
# @starter parse_frame.py
"""parse_frame.py — parse a frame outside-in, following the next-layer pointers.

Usage:  python3 parse_frame.py [frame.bin]
"""
import struct
import sys

ETHERTYPES = {0x0800: "IPv4", 0x0806: "ARP", 0x86DD: "IPv6"}
PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
TCP_FLAGS = [(0x20, "URG"), (0x10, "ACK"), (0x08, "PSH"),
             (0x04, "RST"), (0x02, "SYN"), (0x01, "FIN")]


def mac(raw):
    """Six raw bytes -> the printed form 08:00:27:ab:cd:ef."""
    return ":".join(f"{b:02x}" for b in raw)


def ipv4(raw):
    """Four raw bytes -> dotted decimal."""
    return ".".join(str(b) for b in raw)


def parse_ethernet(frame):
    """Read frame[0:14]. Returns (ethertype, offset of the next header).

    This one is done for you — it is the pattern the other two follow.
    """
    dst, src, ethertype = struct.unpack("!6s6sH", frame[0:14])
    print("Link  [0:14]  Ethernet")
    print(f"  destination MAC : {mac(dst)}")
    print(f"  source MAC      : {mac(src)}")
    print(f"  EtherType       : 0x{ethertype:04x}  -> "
          f"{ETHERTYPES.get(ethertype, 'unknown — look it up in the IANA registry')}")
    return ethertype, 14


def parse_ipv4(frame, off):
    """Read the IPv4 header at `off`. Returns (protocol, transport offset, end)."""
    (version_ihl, tos, total_length, ident, flags_frag,
     ttl, proto, checksum, src, dst) = struct.unpack("!BBHHHBBH4s4s", frame[off:off + 20])

    version = version_ihl >> 4
    ihl = version_ihl & 0x0F
    header_len = ihl * 4

    print(f"\nInternet  [{off}:{off + header_len}]  IPv4")
    print(f"  version / IHL   : {version} / {ihl}  -> header is {header_len} bytes")
    print(f"  DSCP and ECN    : 0x{tos:02x}")
    print(f"  total length    : {total_length}  -> this header + everything it carries")
    print(f"  identification  : 0x{ident:04x}")
    print(f"  flags / offset  : 0x{flags_frag:04x}"
          f"{'  (DF)' if flags_frag & 0x4000 else ''}")
    print(f"  time to live    : {ttl}")
    print(f"  protocol        : {proto}  -> "
          f"{PROTOCOLS.get(proto, 'unknown — look it up in the IANA registry')}")
    print(f"  header checksum : 0x{checksum:04x}")
    print(f"  source          : {ipv4(src)}")
    print(f"  destination     : {ipv4(dst)}")

    transport_off = off + header_len
    end = off + total_length
    return proto, transport_off, end


def parse_tcp(frame, off):
    """Read the TCP header at `off`. Returns the offset where the payload starts."""
    (src_port, dst_port, seq, ack, offset_reserved,
     flags, window, checksum, urgent) = struct.unpack("!HHLLBBHHH", frame[off:off + 20])

    data_offset = offset_reserved >> 4
    header_len = data_offset * 4
    named = "+".join(name for bit, name in TCP_FLAGS if flags & bit) or "none"

    print(f"\nTransport  [{off}:{off + header_len}]  TCP")
    print(f"  source port     : {src_port}")
    print(f"  destination port: {dst_port}  -> hand the data to whatever listens there")
    print(f"  sequence        : 0x{seq:08x}")
    print(f"  acknowledgment  : 0x{ack:08x}")
    print(f"  data offset     : {data_offset}  -> header is {header_len} bytes")
    print(f"  flags           : 0x{flags:02x}  -> {named}")
    print(f"  window          : 0x{window:04x}")
    print(f"  checksum        : 0x{checksum:04x}")
    print(f"  urgent pointer  : 0x{urgent:04x}")
    return off + header_len


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "ref_frame.bin"
    with open(path, "rb") as fh:
        frame = fh.read()
    print(f"[*] {path}: {len(frame)} bytes captured\n")

    ethertype, off = parse_ethernet(frame)
    if ethertype != 0x0800:
        print("\n[!] not IPv4 — the chain stops here.")
        return

    proto, transport_off, end = parse_ipv4(frame, off)
    if proto == 6:
        start = parse_tcp(frame, transport_off)
    else:
        print(f"\n[!] protocol {proto} is not one this parser reads yet — "
              "the chain stops here.")
        return

    payload = frame[start:end]
    print(f"\nApplication  [{start}:{end}]  payload")
    print(f"  {len(payload)} bytes: {payload!r}")
    if end < len(frame):
        print(f"  ({len(frame) - end} trailing byte(s) at [{end}:{len(frame)}] are "
              "padding, not payload)")


if __name__ == "__main__":
    main()
```

**The 59-byte frame:**

```text
(.venv) $ python3 parse_frame.py
[*] ref_frame.bin: 59 bytes captured

Link  [0:14]  Ethernet
  destination MAC : 08:00:27:ab:cd:ef
  source MAC      : 08:00:27:12:34:56
  EtherType       : 0x0800  -> IPv4

Internet  [14:34]  IPv4
  version / IHL   : 4 / 5  -> header is 20 bytes
  DSCP and ECN    : 0x00
  total length    : 45  -> this header + everything it carries
  identification  : 0x1c46
  flags / offset  : 0x4000  (DF)
  time to live    : 64
  protocol        : 6  -> TCP
  header checksum : 0x087d
  source          : 10.0.0.4
  destination     : 10.0.2.5

Transport  [34:54]  TCP
  source port     : 50000
  destination port: 80  -> hand the data to whatever listens there
  sequence        : 0x001a2b3c
  acknowledgment  : 0x00e5f6a7
  data offset     : 5  -> header is 20 bytes
  flags           : 0x18  -> ACK+PSH
  window          : 0xffff
  checksum        : 0x6f69
  urgent pointer  : 0x0000

Application  [54:59]  payload
  5 bytes: b'hello'
```

**The 60-byte capture:**

```text
(.venv) $ python3 parse_frame.py ref_frame_padded.bin
[*] ref_frame_padded.bin: 60 bytes captured

Link  [0:14]  Ethernet
  destination MAC : 08:00:27:ab:cd:ef
  source MAC      : 08:00:27:12:34:56
  EtherType       : 0x0800  -> IPv4

Internet  [14:34]  IPv4
  version / IHL   : 4 / 5  -> header is 20 bytes
  DSCP and ECN    : 0x00
  total length    : 45  -> this header + everything it carries
  identification  : 0x1c46
  flags / offset  : 0x4000  (DF)
  time to live    : 64
  protocol        : 6  -> TCP
  header checksum : 0x087d
  source          : 10.0.0.4
  destination     : 10.0.2.5

Transport  [34:54]  TCP
  source port     : 50000
  destination port: 80  -> hand the data to whatever listens there
  sequence        : 0x001a2b3c
  acknowledgment  : 0x00e5f6a7
  data offset     : 5  -> header is 20 bytes
  flags           : 0x18  -> ACK+PSH
  window          : 0xffff
  checksum        : 0x6f69
  urgent pointer  : 0x0000

Application  [54:59]  payload
  5 bytes: b'hello'
  (1 trailing byte(s) at [59:60] are padding, not payload)
```

![ex2-parse-padded](screenshots/ex2-parse-padded.png)

**Notes for the Exercise 2 questions**

- The chain is followed, never guessed: EtherType `0x0800` → IPv4, protocol `6` → TCP, destination port 80.
- Boundaries come from the headers: transport at `14 + IHL×4 = 34`, payload at `34 + data offset×4 = 54`, end at `14 + total length = 59`.
- Both files give `b'hello'`; in the 60-byte capture the byte at `[59:60]` is Ethernet padding to the 60-byte minimum, reported as padding, not payload.

---

## Choice Exercises (all five done; at least two required)

### Exercise 3: Compute the IPv4 Checksum by Hand

```python
#!/usr/bin/env python3
"""ip_checksum.py — compute and verify the IPv4 header checksum by hand."""
import struct


def ones_complement_sum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return total


def checksum(data):
    return ~ones_complement_sum(data) & 0xFFFF


def main():
    with open("ref_frame.bin", "rb") as fh:
        frame = fh.read()
    ihl = frame[14] & 0x0F
    header = frame[14:14 + ihl * 4]
    carried = struct.unpack("!H", header[10:12])[0]
    zeroed = header[:10] + b"\x00\x00" + header[12:]

    words = struct.unpack(f"!{len(zeroed) // 2}H", zeroed)
    print(f"IPv4 header: {len(header)} bytes (IHL {ihl}), {len(words)} words, checksum field zeroed:")
    print("  " + " ".join(f"{w:04x}" for w in words))

    total = ones_complement_sum(zeroed)
    computed = checksum(zeroed)
    print(f"sum with the checksum field zeroed : 0x{total:04x}")
    print(f"computed checksum                  : 0x{computed:04x}")
    print(f"checksum carried in the packet     : 0x{carried:04x}")
    print(f"match                              : {computed == carried}")

    receiver = ones_complement_sum(header)
    print(f"receiver's sum over the whole header: 0x{receiver:04x}  ->  "
          f"complement 0x{~receiver & 0xFFFF:04x}")

    lowered = bytearray(zeroed)
    lowered[8] = 63
    print(f"after lowering the TTL to 63       : 0x{checksum(bytes(lowered)):04x}")


if __name__ == "__main__":
    main()
```

```text
(.venv) $ python3 ip_checksum.py
IPv4 header: 20 bytes (IHL 5), 10 words, checksum field zeroed:
  4500 002d 1c46 4000 4006 0000 0a00 0004 0a00 0205
sum with the checksum field zeroed : 0xf782
computed checksum                  : 0x087d
checksum carried in the packet     : 0x087d
match                              : True
receiver's sum over the whole header: 0xffff  ->  complement 0x0000
after lowering the TTL to 63       : 0x097d
```

![ex3-checksum](screenshots/ex3-checksum.png)

All four expected values match: `0xf782`, `0x087d`, `0xffff → 0x0000`, `0x097d`. Lowering the TTL and recomputing took three lines: the checksum catches a flipped bit, it does not prove who wrote the header.

### Exercise 4: Find and Fix the Endianness Bugs

```python
#!/usr/bin/env python3
# @starter endian_fix.py
"""endian_fix.py — the same bytes read two ways, and why only one is right.

Usage:  python3 endian_fix.py [frame.bin]
"""
import struct
import sys

# (label, slice, struct letter) — every multi-byte field this frame carries.
FIELDS = [
    ("IPv4 total length", slice(16, 18), "H"),
    ("IPv4 identification", slice(18, 20), "H"),
    ("IPv4 header checksum", slice(24, 26), "H"),
    ("TCP source port", slice(34, 36), "H"),
    ("TCP destination port", slice(36, 38), "H"),
    ("TCP sequence number", slice(38, 42), "L"),
    ("TCP window", slice(48, 50), "H"),
]


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "ref_frame.bin"
    with open(path, "rb") as fh:
        frame = fh.read()

    print(f"{'field':<22} {'bytes':<12} {'right':>14} {'wrong':>16}")
    print("-" * 68)
    for label, where, letter in FIELDS:
        raw = frame[where]
        right = struct.unpack("!" + letter, raw)[0]   # network order: big-endian
        wrong = struct.unpack("<" + letter, raw)[0]   # how an x86 CPU lays it out
        print(f"{label:<22} {raw.hex(' '):<12} {right:>14} {wrong:>16}")

    raw = frame[34:36]
    big = struct.unpack("!H", raw)[0]
    little = struct.unpack("<H", raw)[0]
    print(f"\nsource port bytes {raw.hex(' ')}:")
    print(f"  0x{big:04x} = {big} (correct, big-endian)")
    print(f"  0x{little:04x} = {little} (a real port number, and wrong)")


if __name__ == "__main__":
    main()
```

```text
(.venv) $ python3 endian_fix.py
field                  bytes                 right            wrong
--------------------------------------------------------------------
IPv4 total length      00 2d                    45            11520
IPv4 identification    1c 46                  7238            17948
IPv4 header checksum   08 7d                  2173            32008
TCP source port        c3 50                 50000            20675
TCP destination port   00 50                    80            20480
TCP sequence number    00 1a 2b 3c         1715004       1009457664
TCP window             ff ff                 65535            65535

source port bytes c3 50:
  0xc350 = 50000 (correct, big-endian)
  0x50c3 = 20675 (a real port number, and wrong)
```

![ex4-endian](screenshots/ex4-endian.png)

`!` reads big-endian (the wire's order) and pins each letter to its wire width; `<` reads little-endian as an x86 CPU would. With no prefix at all, `L` is the native 8 bytes on 64-bit Linux, which is why the starter crashed on the 4-byte sequence number. Only `TCP window` (`ff ff`) reads the same both ways, so this bug can pass a test that only looks at some fields.

### Exercise 5: Where the Payload Stops

```python
#!/usr/bin/env python3
"""payload_bounds.py — find where the payload starts and stops, from the headers."""
import struct
import sys


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "ref_frame_padded.bin"
    with open(path, "rb") as fh:
        frame = fh.read()
    print(f"[*] {path}: {len(frame)} bytes")

    ihl = frame[14] & 0x0F
    total_length = struct.unpack("!H", frame[16:18])[0]
    tcp_at = 14 + ihl * 4
    data_offset = frame[tcp_at + 12] >> 4

    start = 14 + ihl * 4 + data_offset * 4
    end = 14 + total_length
    print(f"start = 14 + {ihl}*4 + {data_offset}*4 = {start}")
    print(f"end   = 14 + {total_length} = {end}")

    right = frame[start:end]
    wrong = frame[start:]
    print(f"frame[{start}:{end}] = {right!r}  ({len(right)} bytes)")
    print(f"frame[{start}:]   = {wrong!r}  ({len(wrong)} bytes)")

    if len(frame) > end:
        print(f"trailing bytes [{end}:{len(frame)}]: {frame[end:].hex(' ')}  -> padding, not payload")
    else:
        print("nothing trailing: the frame ends where the header says")


if __name__ == "__main__":
    main()
```

```text
(.venv) $ python3 payload_bounds.py ref_frame.bin
[*] ref_frame.bin: 59 bytes
start = 14 + 5*4 + 5*4 = 54
end   = 14 + 45 = 59
frame[54:59] = b'hello'  (5 bytes)
frame[54:]   = b'hello'  (5 bytes)
nothing trailing: the frame ends where the header says
(.venv) $ python3 payload_bounds.py ref_frame_padded.bin
[*] ref_frame_padded.bin: 60 bytes
start = 14 + 5*4 + 5*4 = 54
end   = 14 + 45 = 59
frame[54:59] = b'hello'  (5 bytes)
frame[54:]   = b'hello\x00'  (6 bytes)
trailing bytes [59:60]: 00  -> padding, not payload
```

![ex5-bounds](screenshots/ex5-bounds.png)

`frame[54:]` would hand the application `b'hello\x00'`: one padding byte that was never sent. Only `14 + total_length` gives the real end.

### Exercise 6: Write a Hexdump From Scratch

```python
#!/usr/bin/env python3
"""my_hexdump.py — reproduce `hexdump -C` byte for byte."""
import sys


def line(offset, chunk):
    slots = [f"{b:02x} " if i < len(chunk) else "   " for i, b in enumerate(chunk.ljust(16, b"\0"))]
    hex_part = "".join(slots[:8]) + " " + "".join(slots[8:])
    text = "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in chunk)
    return f"{offset:08x}  {hex_part} |{text}|"


def main():
    with open(sys.argv[1], "rb") as fh:
        data = fh.read()
    previous = None
    starred = False
    for offset in range(0, len(data), 16):
        chunk = data[offset:offset + 16]
        if chunk == previous and len(chunk) == 16:
            if not starred:
                print("*")
                starred = True
            continue
        print(line(offset, chunk))
        previous = chunk
        starred = False
    print(f"{len(data):08x}")


if __name__ == "__main__":
    main()
```

```text
(.venv) $ diff <(python3 my_hexdump.py ref_frame.bin) <(hexdump -C ref_frame.bin) && echo "IDENTICAL"
IDENTICAL
(.venv) $ diff <(python3 my_hexdump.py ref_frame_padded.bin) <(hexdump -C ref_frame_padded.bin) && echo "IDENTICAL"
IDENTICAL
(.venv) $ python3 my_hexdump.py ref_frame.bin
00000000  08 00 27 ab cd ef 08 00  27 12 34 56 08 00 45 00  |..'.....'.4V..E.|
00000010  00 2d 1c 46 40 00 40 06  08 7d 0a 00 00 04 0a 00  |.-.F@.@..}......|
00000020  02 05 c3 50 00 50 00 1a  2b 3c 00 e5 f6 a7 50 18  |...P.P..+<....P.|
00000030  ff ff 6f 69 00 00 68 65  6c 6c 6f                 |..oi..hello|
0000003b
(.venv) $ hexdump -C ref_frame.bin
00000000  08 00 27 ab cd ef 08 00  27 12 34 56 08 00 45 00  |..'.....'.4V..E.|
00000010  00 2d 1c 46 40 00 40 06  08 7d 0a 00 00 04 0a 00  |.-.F@.@..}......|
00000020  02 05 c3 50 00 50 00 1a  2b 3c 00 e5 f6 a7 50 18  |...P.P..+<....P.|
00000030  ff ff 6f 69 00 00 68 65  6c 6c 6f                 |..oi..hello|
0000003b
```

![ex6-hexdump](screenshots/ex6-hexdump.png)

Both `diff`s printed nothing and `IDENTICAL`: the output matches `hexdump -C` byte for byte, including the two-space gaps, the short final line and the closing length.

### Exercise 7: The Same Frame, With UDP

```python
#!/usr/bin/env python3
"""build_udp.py — the reference frame rebuilt with UDP, then parsed back."""
import struct

DST_MAC = bytes.fromhex("080027abcdef")
SRC_MAC = bytes.fromhex("080027123456")
SRC_IP = bytes([10, 0, 0, 4])
DST_IP = bytes([10, 0, 2, 5])
SRC_PORT, DST_PORT = 50000, 53
PAYLOAD = b"hello"


def ones_complement_sum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return total


def checksum(data):
    return ~ones_complement_sum(data) & 0xFFFF


def build():
    udp_length = 8 + len(PAYLOAD)
    udp_zero = struct.pack("!HHHH", SRC_PORT, DST_PORT, udp_length, 0)
    pseudo = struct.pack("!4s4sBBH", SRC_IP, DST_IP, 0, 17, udp_length)
    udp_sum = checksum(pseudo + udp_zero + PAYLOAD)
    udp = struct.pack("!HHHH", SRC_PORT, DST_PORT, udp_length, udp_sum)

    total_length = 20 + udp_length
    ip_zero = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_length, 0x1C46, 0x4000,
                          64, 17, 0, SRC_IP, DST_IP)
    ip = ip_zero[:10] + struct.pack("!H", checksum(ip_zero)) + ip_zero[12:]
    eth = struct.pack("!6s6sH", DST_MAC, SRC_MAC, 0x0800)
    return eth + ip + udp + PAYLOAD


def parse(frame):
    ethertype = struct.unpack("!H", frame[12:14])[0]
    print(f"EtherType  : 0x{ethertype:04x}")
    ihl = frame[14] & 0x0F
    total_length = struct.unpack("!H", frame[16:18])[0]
    proto = frame[23]
    print(f"protocol   : {proto} (UDP)" if proto == 17 else f"protocol   : {proto}")
    transport = 14 + ihl * 4
    src, dst, length, csum = struct.unpack("!HHHH", frame[transport:transport + 8])
    print(f"UDP        : src {src}  dst {dst}  length {length}  checksum 0x{csum:04x}")
    payload = frame[transport + 8:14 + total_length]
    print(f"payload    : [{transport + 8}:{14 + total_length}] {payload!r}")


def main():
    frame = build()
    with open("udp_frame.bin", "wb") as fh:
        fh.write(frame)
    print(f"[+] udp_frame.bin  {len(frame)} bytes")
    print(f"    {frame.hex(' ')}\n")
    parse(frame)


if __name__ == "__main__":
    main()
```

```text
(.venv) $ python3 build_udp.py
[+] udp_frame.bin  47 bytes
    08 00 27 ab cd ef 08 00 27 12 34 56 08 00 45 00 00 21 1c 46 40 00 40 11 08 7e 0a 00 00 04 0a 00 02 05 c3 50 00 35 00 0d e2 73 68 65 6c 6c 6f

EtherType  : 0x0800
protocol   : 17 (UDP)
UDP        : src 50000  dst 53  length 13  checksum 0xe273
payload    : [42:47] b'hello'
(.venv) $ python3 parse_frame.py udp_frame.bin
[*] udp_frame.bin: 47 bytes captured

Link  [0:14]  Ethernet
  destination MAC : 08:00:27:ab:cd:ef
  source MAC      : 08:00:27:12:34:56
  EtherType       : 0x0800  -> IPv4

Internet  [14:34]  IPv4
  version / IHL   : 4 / 5  -> header is 20 bytes
  DSCP and ECN    : 0x00
  total length    : 33  -> this header + everything it carries
  identification  : 0x1c46
  flags / offset  : 0x4000  (DF)
  time to live    : 64
  protocol        : 17  -> UDP
  header checksum : 0x087e
  source          : 10.0.0.4
  destination     : 10.0.2.5

[!] protocol 17 is not one this parser reads yet — the chain stops here.
(.venv) $ hexdump -C udp_frame.bin
00000000  08 00 27 ab cd ef 08 00  27 12 34 56 08 00 45 00  |..'.....'.4V..E.|
00000010  00 21 1c 46 40 00 40 11  08 7e 0a 00 00 04 0a 00  |.!.F@.@..~......|
00000020  02 05 c3 50 00 35 00 0d  e2 73 68 65 6c 6c 6f     |...P.5...shello|
0000002f
```

![ex7-udp](screenshots/ex7-udp.png)

The frame is 47 bytes (14 + 20 + 8 + 5), with protocol 17, total length 33 and an IPv4 checksum computed (`0x087e`). The Exercise 2 parser stops at "protocol 17 is not one this parser reads yet": it followed the chain correctly to a protocol it does not read.

---

## Exercise 8: Reading an Unfamiliar Header

```python
#!/usr/bin/env python3
"""parse_arp.py — read an ARP frame from its layout table alone."""
import struct
import sys

OPERATIONS = {1: "request (who has ...?)", 2: "reply (... is at ...)"}


def mac(raw):
    return ":".join(f"{b:02x}" for b in raw)


def ipv4(raw):
    return ".".join(str(b) for b in raw)


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "arp_frame.bin"
    with open(path, "rb") as fh:
        frame = fh.read()
    print(f"[*] {path}: {len(frame)} bytes\n")

    dst, src, ethertype = struct.unpack("!6s6sH", frame[0:14])
    print("Ethernet [0:14]")
    print(f"  destination MAC : {mac(dst)}", end="")
    if dst == b"\xff" * 6:
        print("  -> broadcast: every host on the segment receives this frame")
    else:
        print()
    print(f"  source MAC      : {mac(src)}")
    print(f"  EtherType       : 0x{ethertype:04x}")
    if ethertype != 0x0806:
        print("\n[!] not ARP (0x0806) — stopping here.")
        return
    print("                    -> 0x0806 is ARP in the IANA EtherType registry")

    (htype, ptype, hlen, plen, oper,
     sha, spa, tha, tpa) = struct.unpack("!HHBBH6s4s6s4s", frame[14:42])
    print("\nARP [14:42]")
    print(f"  hardware type   : {htype} ({'Ethernet' if htype == 1 else 'other'})")
    print(f"  protocol type   : 0x{ptype:04x} ({'IPv4' if ptype == 0x0800 else 'other'})")
    print(f"  hw addr length  : {hlen}")
    print(f"  proto addr len  : {plen}")
    print(f"  operation       : {oper} -> {OPERATIONS.get(oper, 'unknown')}")
    print(f"  sender MAC      : {mac(sha)}")
    print(f"  sender IP       : {ipv4(spa)}")
    print(f"  target MAC      : {mac(tha)}", end="")
    if tha == bytes(6):
        print("  -> all zeros: the blank in the question, the MAC the sender is asking for")
    else:
        print()
    print(f"  target IP       : {ipv4(tpa)}")
    if oper == 1 and tha == bytes(6):
        print(f"\n  => {ipv4(spa)} at {mac(sha)} asks everyone: who has {ipv4(tpa)}? Tell {ipv4(spa)}.")

    trailing = frame[42:]
    if trailing:
        print(f"\n[{42}:{len(frame)}] {len(trailing)} bytes: Ethernet padding to the 60-byte minimum, not data")


if __name__ == "__main__":
    main()
```

```text
(.venv) $ python3 make_arp_frame.py
[+] arp_frame.bin  60 bytes
[*] Start with:  hexdump -C arp_frame.bin
(.venv) $ hexdump -C arp_frame.bin
00000000  ff ff ff ff ff ff 08 00  27 12 34 56 08 06 00 01  |........'.4V....|
00000010  08 00 06 04 00 01 08 00  27 12 34 56 0a 00 00 04  |........'.4V....|
00000020  00 00 00 00 00 00 0a 00  00 01 00 00 00 00 00 00  |................|
00000030  00 00 00 00 00 00 00 00  00 00 00 00              |............|
0000003c
(.venv) $ python3 parse_frame.py arp_frame.bin
[*] arp_frame.bin: 60 bytes captured

Link  [0:14]  Ethernet
  destination MAC : ff:ff:ff:ff:ff:ff
  source MAC      : 08:00:27:12:34:56
  EtherType       : 0x0806  -> ARP

[!] not IPv4 — the chain stops here.
(.venv) $ python3 parse_arp.py
[*] arp_frame.bin: 60 bytes

Ethernet [0:14]
  destination MAC : ff:ff:ff:ff:ff:ff  -> broadcast: every host on the segment receives this frame
  source MAC      : 08:00:27:12:34:56
  EtherType       : 0x0806
                    -> 0x0806 is ARP in the IANA EtherType registry

ARP [14:42]
  hardware type   : 1 (Ethernet)
  protocol type   : 0x0800 (IPv4)
  hw addr length  : 6
  proto addr len  : 4
  operation       : 1 -> request (who has ...?)
  sender MAC      : 08:00:27:12:34:56
  sender IP       : 10.0.0.4
  target MAC      : 00:00:00:00:00:00  -> all zeros: the blank in the question, the MAC the sender is asking for
  target IP       : 10.0.0.1

  => 10.0.0.4 at 08:00:27:12:34:56 asks everyone: who has 10.0.0.1? Tell 10.0.0.4.

[42:60] 18 bytes: Ethernet padding to the 60-byte minimum, not data
```

![ex8-arp](screenshots/ex8-arp.png)

**The protocol:** ARP (Address Resolution Protocol), identified from the EtherType `0x0806`, which the IANA EtherType registry assigns to ARP; the Exercise 2 parser stopped there because it reads only `0x0800`.

**Notes for the Exercise 8 questions**

- Format string `'!HHBBH6s4s6s4s'`: 2+2+1+1+2+6+4+6+4 = 28 bytes, the table's layout.
- The destination MAC `ff:ff:ff:ff:ff:ff` is broadcast: every host on the segment receives the frame.
- The target hardware address is all zeros: it is the blank in the question. Operation 1 is a request: `10.0.0.4` at `08:00:27:12:34:56` asks who has `10.0.0.1`, because it does not yet know that host's MAC.
- The 18 bytes after the 28-byte ARP message are Ethernet padding to the 60-byte minimum, not data.

---

## CTF Challenges

### Challenge 1: Read the Length (required)

```python
#!/usr/bin/env python3
"""solve1.py — Challenge 1: carve each payload where the headers say it is."""
import struct

SLOT = 128

with open("chal1.bin", "rb") as fh:
    blob = fh.read()

flag = b""
for n in range(len(blob) // SLOT):
    s = blob[n * SLOT:(n + 1) * SLOT]
    ihl = s[14] & 0x0F
    total_length = struct.unpack("!H", s[16:18])[0]
    transport = 14 + ihl * 4
    data_offset = s[transport + 12] >> 4
    start = transport + data_offset * 4
    end = 14 + total_length
    piece = s[start:end]
    print(f"slot {n}: ihl {ihl}, data offset {data_offset}, payload [{start}:{end}] = {piece!r}")
    flag += piece
print("flag:", flag.decode())
```

```text
(.venv) $ strings -n 5 chal1.bin
FLAG{0pt10n}FLAG{r34d
FLAG{0pt10n}_th3_FLAG{sl4ck_1s_n0t_p4yl04d}
FLAG{0pt10n}l3ngth}
(.venv) $ python3 solve1.py
slot 0: ihl 5, data offset 8, payload [66:75] = b'FLAG{r34d'
slot 1: ihl 5, data offset 8, payload [66:71] = b'_th3_'
slot 2: ihl 5, data offset 8, payload [66:73] = b'l3ngth}'
flag: FLAG{r34d_th3_l3ngth}
```

![ctf1](screenshots/ctf1.png)

**Flag:** `FLAG{r34d_th3_l3ngth}`

**Approach:** for each 128-byte slot, read IHL and the TCP data offset (8 here, not 5) to find where the payload starts and the IPv4 total length to find where it stops, then join `slot[start:end]` in slot order; the option bytes and the buffer slack are never touched.

### Challenge 2: Read a Multi-Byte Value Correctly

```python
#!/usr/bin/env python3
"""solve2.py — Challenge 2: order the fragments by the identification field, read big-endian."""
import struct

SLOT = 128

with open("chal2.bin", "rb") as fh:
    blob = fh.read()

fragments = []
for n in range(len(blob) // SLOT):
    s = blob[n * SLOT:(n + 1) * SLOT]
    ihl = s[14] & 0x0F
    total_length = struct.unpack("!H", s[16:18])[0]
    transport = 14 + ihl * 4
    start = transport + (s[transport + 12] >> 4) * 4
    piece = s[start:14 + total_length]
    big = struct.unpack("!H", s[18:20])[0]
    little = struct.unpack("<H", s[18:20])[0]
    print(f"slot {n}: id bytes {s[18:20].hex(' ')}  big-endian {big:#06x}  little-endian {little:#06x}  {piece!r}")
    fragments.append((big, little, piece))

wire = b"".join(p for _, _, p in sorted(fragments, key=lambda f: f[0]))
other = b"".join(p for _, _, p in sorted(fragments, key=lambda f: f[1]))
print("ordered by the wire's reading (big-endian):", wire.decode())
print("ordered by the other reading (little-endian):", other.decode())
print("flag:", wire.decode())
```

```text
(.venv) $ strings -n 4 chal2.bin
0rd3r
FLAG{
3rs}
byt3_
_m4tt
(.venv) $ python3 solve2.py
slot 0: id bytes 03 04  big-endian 0x0304  little-endian 0x0403  b'0rd3r'
slot 1: id bytes 01 03  big-endian 0x0103  little-endian 0x0301  b'FLAG{'
slot 2: id bytes 05 02  big-endian 0x0502  little-endian 0x0205  b'3rs}'
slot 3: id bytes 02 01  big-endian 0x0201  little-endian 0x0102  b'byt3_'
slot 4: id bytes 04 05  big-endian 0x0405  little-endian 0x0504  b'_m4tt'
ordered by the wire's reading (big-endian): FLAG{byt3_0rd3r_m4tt3rs}
ordered by the other reading (little-endian): byt3_3rs}FLAG{0rd3r_m4tt
flag: FLAG{byt3_0rd3r_m4tt3rs}
```

![ctf2](screenshots/ctf2.png)

**Flag:** `FLAG{byt3_0rd3r_m4tt3rs}`

**Approach:** carve each payload from the headers, read the identification at `slot[18:20]` with `!H` (big-endian) and sort by it; the `<H` reading gives the plausible-looking but wrong `byt3_3rs}FLAG{0rd3r_m4tt`.

### Challenge 3: Follow the Chain

```python
#!/usr/bin/env python3
"""solve3.py — Challenge 3: take a payload only when the whole chain says IPv4 -> TCP -> port 80."""
import struct

SLOT = 128
NAMES = {0x0806: "ARP", 0x86DD: "IPv6"}

with open("chal3.bin", "rb") as fh:
    blob = fh.read()

flag = b""
for n in range(len(blob) // SLOT):
    s = blob[n * SLOT:(n + 1) * SLOT]
    ethertype = struct.unpack("!H", s[12:14])[0]
    if ethertype != 0x0800:
        print(f"slot {n}: skip — EtherType 0x{ethertype:04x} ({NAMES.get(ethertype, 'other')}) is not IPv4")
        continue
    proto = s[23]
    if proto != 6:
        print(f"slot {n}: skip — IPv4 protocol {proto} is not TCP")
        continue
    ihl = s[14] & 0x0F
    total_length = struct.unpack("!H", s[16:18])[0]
    transport = 14 + ihl * 4
    dst_port = struct.unpack("!H", s[transport + 2:transport + 4])[0]
    if dst_port != 80:
        print(f"slot {n}: skip — TCP destination port {dst_port} is not 80")
        continue
    data_offset = s[transport + 12] >> 4
    start = transport + data_offset * 4
    piece = s[start:14 + total_length]
    print(f"slot {n}: take — IHL {ihl}, data offset {data_offset}, payload [{start}:{14 + total_length}] {piece!r}")
    flag += piece
print("flag:", flag.decode())
```

```text
(.venv) $ strings -n 4 chal3.bin
FLAG{f0ll
[9_n0t_th1s_
0w_th3_
_0r_th1s_
p01nt
_n0r_th1s_
3rs}
_d3f1n1t3ly_n0t_
(.venv) $ python3 solve3.py
slot 0: take — IHL 5, data offset 5, payload [54:63] b'FLAG{f0ll'
slot 1: skip — IPv4 protocol 17 is not TCP
slot 2: take — IHL 6, data offset 5, payload [58:65] b'0w_th3_'
slot 3: skip — EtherType 0x0806 (ARP) is not IPv4
slot 4: take — IHL 5, data offset 7, payload [62:67] b'p01nt'
slot 5: skip — EtherType 0x86dd (IPv6) is not IPv4
slot 6: take — IHL 5, data offset 5, payload [54:58] b'3rs}'
slot 7: skip — TCP destination port 443 is not 80
flag: FLAG{f0ll0w_th3_p01nt3rs}
```

![ctf3](screenshots/ctf3.png)

**Flag:** `FLAG{f0ll0w_th3_p01nt3rs}`

**Approach:** take a slot only when EtherType is `0x0800`, protocol is 6 and the destination port is 80, and compute each payload's bounds from IHL, data offset and total length; four slots are skipped for four different reasons (UDP, ARP, IPv6, port 443), and two kept slots have wider headers (IHL 6, data offset 7).

**Cleanup:**

```text
(.venv) $ bash ctf_cleanup.sh
[+] Challenge captures removed. Recreate them with: python3 ctf_setup.py
```

---

## Anything that failed

- Nothing failed in the final runs. The guide's `strings` warnings showed up as expected: `strings` printed decoy flags (`FLAG{0pt10n}`, `FLAG{sl4ck_1s_n0t_p4yl04d}`) that the solvers never read, because they are in TCP options and buffer slack.

## AI Assistance

- **Tool:** Claude (Anthropic), via Claude Code.
- **What it did:** set up the lab environment, assisted through code implementations, and drafted the answers.
- **What I did myself:** prompting, implementation, running the code, and taking screenshots from outputs.
