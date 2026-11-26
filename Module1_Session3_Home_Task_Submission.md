# Module 1 · Session 3 — Home Task Submission

## Scapy and Raw Packet Crafting

**Name:** Yasser Mohamed Ismail

**Date:** 26 November 2026

> **Run environment.** Every run below was made as the user `yasser` in a GitHub Codespace (Ubuntu 24.04, Python 3.14, Docker 29) standing in for the Kali VM, in `~/cyberlabs/Module1-Network-Attacks-and-Defense/Session3` with Scapy 2.8.0 in its `.venv`, against the guide's lab (bridge `m1s3-lab`, target `10.10.3.10`). Prompts are shortened to `(.venv) $`. See **AI Assistance** at the end.

---

## Task 1: Read One Datagram Before and After Its Build

```python
# @starter inspect_datagram.py
"""inspect_datagram.py: read one datagram's fields before its build, after it, and as bytes"""
from scapy.all import IPv6, UDP, hexdump, ls

datagram = IPv6(src="fd00::4", dst="fd00::2:5") / UDP(sport=40000, dport=7777) / b"status=ok;uptime=86400"

print("=== ls(UDP) ===")
ls(UDP)
print("=== show() ===")
datagram.show()
print("=== show2() ===")
datagram.show2()
print("=== hexdump() ===")
hexdump(datagram)
```

```text
(.venv) $ python3 inspect_datagram.py
=== ls(UDP) ===
sport      : ShortEnumField                      = ('53')
dport      : ShortEnumField                      = ('53')
len        : ShortField                          = ('None')
chksum     : XShortField                         = ('None')
=== show() ===
###[ IPv6 ]###
  version   = 6
  tc        = 0
  fl        = 0
  plen      = None
  nh        = UDP
  hlim      = 64
  src       = fd00::4
  dst       = fd00::2:5
###[ UDP ]###
     sport     = 40000
     dport     = 7777
     len       = None
     chksum    = None
###[ Raw ]###
        load      = b'status=ok;uptime=86400'

=== show2() ===
###[ IPv6 ]###
  version   = 6
  tc        = 0
  fl        = 0
  plen      = 30
  nh        = UDP
  hlim      = 64
  src       = fd00::4
  dst       = fd00::2:5
###[ UDP ]###
     sport     = 40000
     dport     = 7777
     len       = 30
     chksum    = 0x5d21
###[ Raw ]###
        load      = b'status=ok;uptime=86400'

=== hexdump() ===
0000  60 00 00 00 00 1E 11 40 FD 00 00 00 00 00 00 00  `......@........
0010  00 00 00 00 00 00 00 04 FD 00 00 00 00 00 00 00  ................
0020  00 00 00 00 00 02 00 05 9C 40 1E 61 00 1E 5D 21  .........@.a..]!
0030  73 74 61 74 75 73 3D 6F 6B 3B 75 70 74 69 6D 65  status=ok;uptime
0040  3D 38 36 34 30 30                                =86400
```

![ht1](screenshots/ht1.png)

1. The `show2()` section.
   - **1a.** `plen = 30`
   - **1b.** `len = 30`
   - **1c.** `chksum = 0x5d21`
2. The `hexdump()` section.
   - **2a.** **5** rows.
   - **2b.** **70** bytes: the 40-byte IPv6 header, the 8-byte UDP header and 22 bytes of data. In `show()` the same three fields read `None`, because the build has not filled them yet.

---

## Task 2: Report Where Dissection Stops

```python
"""where_stops.py: report where dissection of each frame stops, and how much it left unread"""
import sys

from scapy.all import Ether, Raw

if len(sys.argv) < 2:
    sys.exit("usage: python3 where_stops.py FRAME_FILE [FRAME_FILE ...]")

for name in sys.argv[1:]:
    with open(name, "rb") as capture:
        frame_bytes = capture.read()
    frame = Ether(frame_bytes)
    layers = frame.layers()
    names = [layer.__name__ for layer in layers]
    print(f"{name}: {len(frame_bytes)} bytes  {' / '.join(names)}")
    last_named = [n for n in names if n != "Raw"][-1]
    raw_length = len(frame[Raw].load) if Raw in frame else 0
    print(f"    last layer named: {last_named}, Raw holds {raw_length} bytes")
```

```text
(.venv) $ python3 make_unbound_frames.py
wrote frame_udp.bin: 60 bytes
wrote frame_88b5.bin: 60 bytes
wrote frame_253.bin: 60 bytes
```

```text
(.venv) $ python3 where_stops.py frame_udp.bin frame_88b5.bin frame_253.bin
frame_udp.bin: 60 bytes  Ether / IP / UDP / Raw
    last layer named: UDP, Raw holds 18 bytes
frame_88b5.bin: 60 bytes  Ether / Raw
    last layer named: Ether, Raw holds 46 bytes
frame_253.bin: 60 bytes  Ether / IP / Raw
    last layer named: IP, Raw holds 26 bytes
```

![ht2](screenshots/ht2.png)

1. `frame_88b5.bin`.
   - **1a.** `Ether`: EtherType `0x88b5` has no class bound to it.
   - **1b.** **46** bytes: everything after the 14-byte Ethernet header.
2. `frame_253.bin`.
   - **2a.** `IP`: IPv4 protocol `253` has no class bound to it.
   - **2b.** **26** bytes: the 46-byte IPv4 packet minus its 20-byte header.

---

## Task 3: Run the Echo Exchange at Layer 2 With `srp1`

```python
# @starter l2_echo.py
"""l2_echo.py: send the echo request inside a frame you build with srp1, and compare the reply with sr1's"""
import sys

from scapy.all import Ether, IP, ICMP, conf, srp1, sr1

conf.verb = 0
if len(sys.argv) != 4:
    sys.exit("usage: sudo .venv/bin/python l2_echo.py INTERFACE TARGET_ADDRESS TARGET_MAC")
interface, target_address, target_mac = sys.argv[1:4]

echo_request = IP(dst=target_address) / ICMP(id=0x2468, seq=1) / b"layer2"
request_frame = Ether(dst=target_mac) / echo_request
print("frame sent:", request_frame.summary())

frame_reply = srp1(request_frame, iface=interface, timeout=2)
print("srp1 reply:", frame_reply.summary())
print("   Ethernet source", frame_reply[Ether].src, "destination", frame_reply[Ether].dst,
      "type", hex(frame_reply[Ether].type))
print("   Ether in the reply:", Ether in frame_reply)

packet_reply = sr1(echo_request, timeout=2)
print("sr1 reply: ", packet_reply.summary())
print("   Ether in the reply:", Ether in packet_reply)
```

```text
(.venv) $ sudo .venv/bin/python l2_echo.py m1s3-lab 10.10.3.10 02:42:0a:0a:03:0a
frame sent: Ether / IP / ICMP 10.10.3.1 > 10.10.3.10 echo-request 0 / Raw
srp1 reply: Ether / IP / ICMP 10.10.3.10 > 10.10.3.1 echo-reply 0 / Raw
   Ethernet source 02:42:0a:0a:03:0a destination 6a:ac:95:b8:67:97 type 0x800
   Ether in the reply: True
sr1 reply:  IP / ICMP 10.10.3.10 > 10.10.3.1 echo-reply 0 / Raw
   Ether in the reply: False
```

![ht3](screenshots/ht3.png)

1. The `srp1` reply.
   - **1a.** `Ether / IP / ICMP 10.10.3.10 > 10.10.3.1 echo-reply 0 / Raw`
   - **1b.** EtherType **`0x800`**. Its Ethernet source is the target's MAC, `02:42:0a:0a:03:0a`.
2. The `sr1` reply.
   - **2a.** `IP / ICMP 10.10.3.10 > 10.10.3.1 echo-reply 0 / Raw`: it starts at IPv4, so `Ether in the reply: False`.

---

## Task 4: Count the Packets a Kernel Filter Keeps From Python

```python
"""count_filter.py: count the packets that reach Python with a kernel filter and without one"""
import sys

from scapy.all import ICMP, conf, sniff

conf.verb = 0
if len(sys.argv) != 3 or sys.argv[2] not in ("filter", "lfilter"):
    sys.exit("usage: sudo .venv/bin/python count_filter.py INTERFACE filter|lfilter")
interface, mode = sys.argv[1], sys.argv[2]

calls = 0


def is_icmp(packet):
    """Count every call, and keep the packet when it carries ICMP."""
    global calls
    calls += 1
    return ICMP in packet


options = {"iface": interface, "count": 2, "lfilter": is_icmp}
if mode == "filter":
    options["filter"] = "icmp"

print(f"mode {mode}: waiting for the sender in the other terminal ...")
kept = sniff(**options)
print(f"packets that reached Python: {calls}")
print("sniff returned:", kept)
for packet in kept:
    print("  ", packet.summary())
```

**Mode `filter`:**

```text
(.venv) $ sudo .venv/bin/python count_filter.py m1s3-lab filter
mode filter: waiting for the sender in the other terminal ...
packets that reached Python: 2
sniff returned: <Sniffed: TCP:0 UDP:0 ICMP:2 Other:0>
   Ether / IP / ICMP 10.10.3.1 > 10.10.3.10 echo-request 0 / Raw
   Ether / IP / ICMP 10.10.3.10 > 10.10.3.1 echo-reply 0 / Raw
```

```text
(.venv) $ sudo .venv/bin/python -c "from scapy.all import IP, ICMP, conf, sr1; conf.verb = 0; print(sr1(IP(dst='10.10.3.10') / ICMP(id=0x2468, seq=7) / b'count', timeout=2).summary())"
IP / ICMP 10.10.3.10 > 10.10.3.1 echo-reply 0 / Raw
```

**Mode `lfilter`:**

```text
(.venv) $ sudo .venv/bin/python count_filter.py m1s3-lab lfilter
mode lfilter: waiting for the sender in the other terminal ...
packets that reached Python: 4
sniff returned: <Sniffed: TCP:0 UDP:0 ICMP:2 Other:0>
   Ether / IP / ICMP 10.10.3.1 > 10.10.3.10 echo-request 0 / Raw
   Ether / IP / ICMP 10.10.3.10 > 10.10.3.1 echo-reply 0 / Raw
```

```text
(.venv) $ sudo .venv/bin/python -c "from scapy.all import IP, ICMP, conf, sr1; conf.verb = 0; print(sr1(IP(dst='10.10.3.10') / ICMP(id=0x2468, seq=7) / b'count', timeout=2).summary())"
IP / ICMP 10.10.3.10 > 10.10.3.1 echo-reply 0 / Raw
```

![ht4-lfilter](screenshots/ht4-lfilter.png)

1. The capture in mode `lfilter`.
   - **1a.** **4** packets reached Python: the new Scapy process's ARP request and reply first, then the echo request and its reply. With the kernel filter `icmp`, only **2** reached Python: the ARP frames were dropped in the kernel and never cost Python anything. Both modes kept the same two ICMP packets.

---

## Anything that failed

- Nothing failed in the final runs. Before each Task 4 capture the bridge's neighbour table was flushed, so the sender's MAC lookup was guaranteed to put its ARP packets on the link, as the task describes.

## AI Assistance

- **Tool:** Claude (Anthropic), via Claude Code.
- **What it did:** set up the lab environment, assisted through code implementations, and drafted the answers.
- **What I did myself:** prompting, implementation, running the code, and taking screenshots from outputs.
