# Module 1 · Session 3 — Practical Guide Submission

## Scapy and Raw Packet Crafting

**Name:** Yasser Mohamed Ismail

**Date:** 26 November 2026

> **Run environment.** Every run below was made as the user `yasser` in a GitHub Codespace (Ubuntu 24.04, Python 3.14, Docker 29) standing in for the Kali VM, in `~/cyberlabs/Module1-Network-Attacks-and-Defense/Session3`, with Scapy 2.8.0 in the session's `.venv`. The lab is the guide's own `lab/compose.yaml`: the bridge `m1s3-lab` on `10.10.3.0/24`, the codespace as `10.10.3.1`, and the target container at `10.10.3.10` / `02:42:0a:0a:03:0a`. Prompts are shortened to `(.venv) $`. See **AI Assistance** at the end.

---

## Setup

**Virtual environment and Scapy, with and without `sudo`:**

```text
$ python3 -m venv .venv
$ source .venv/bin/activate
(.venv) $ which python3
/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session3/.venv/bin/python3
(.venv) $ python3 -m pip install -q scapy==2.8.0

[notice] A new release of pip is available: 25.3 -> 26.3
[notice] To update, run: pip install --upgrade pip
(.venv) $ python3 -c "import scapy; print(scapy.__version__)"
2.8.0
(.venv) $ sudo .venv/bin/python -c "import scapy; print(scapy.__version__)"
2.8.0
```

**`lab/compose.yaml`:**

```yaml
# @infra compose.yaml
# @expect from lab/: "docker compose up -d" starts m1s3-target-1, the bridge m1s3-lab holds 10.10.3.1/24, and the target 10.10.3.10 answers ping
name: m1s3
services:
  target:
    image: alpine:3.24
    hostname: target
    init: true
    command: ["sleep", "infinity"]
    networks:
      lab:
        ipv4_address: 10.10.3.10
        mac_address: "02:42:0a:0a:03:0a"
networks:
  lab:
    driver: bridge
    driver_opts:
      com.docker.network.bridge.name: m1s3-lab
    ipam:
      config:
        - subnet: 10.10.3.0/24
          gateway: 10.10.3.1
```

**The lab:**

```text
(.venv) $ mkdir -p lab
(.venv) $ cd lab
(.venv) $ docker compose up -d 2>&1 | tail -8
 Network m1s3_lab Creating 
 Network m1s3_lab Creating 
 Network m1s3_lab Created 
 Network m1s3_lab Created 
 Container m1s3-target-1 Creating 
 Container m1s3-target-1 Created 
 Container m1s3-target-1 Starting 
 Container m1s3-target-1 Started 
(.venv) $ docker compose ps
NAME            IMAGE         COMMAND            SERVICE   CREATED        STATUS                  PORTS
m1s3-target-1   alpine:3.24   "sleep infinity"   target    1 second ago   Up Less than a second   
(.venv) $ ip -br -4 addr show m1s3-lab
m1s3-lab         UP             10.10.3.1/24 
(.venv) $ ping -c 2 10.10.3.10
PING 10.10.3.10 (10.10.3.10) 56(84) bytes of data.
64 bytes from 10.10.3.10: icmp_seq=1 ttl=64 time=0.080 ms
64 bytes from 10.10.3.10: icmp_seq=2 ttl=64 time=0.042 ms

--- 10.10.3.10 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1033ms
rtt min/avg/max/mdev = 0.042/0.061/0.080/0.019 ms
(.venv) $ cd ..
```

---

## Exercise 1: Rebuild the Reference Frame With Layer Objects

```python
# @starter rebuild_frame.py
"""rebuild_frame.py: rebuild the reference frame with Scapy and compare it with your own build"""
import sys
from pathlib import Path

from scapy.all import Ether, IP, TCP, raw

if len(sys.argv) != 2:
    sys.exit("usage: python3 rebuild_frame.py PATH_TO_built_frame.bin")
own_build = Path(sys.argv[1]).read_bytes()

SEQ, ACK = 0x001A2B3C, 0x00E5F6A7

scapy_packet = (Ether(dst="08:00:27:ab:cd:ef", src="08:00:27:12:34:56")
                / IP(src="10.0.0.4", dst="10.0.2.5", id=0x1C46, flags="DF")
                / TCP(sport=50000, dport=80, seq=SEQ, ack=ACK, flags="PA", window=0xFFFF)
                / b"hello")
print("before the build:", "IPv4 len", scapy_packet[IP].len, "IPv4 chksum", scapy_packet[IP].chksum,
      "TCP chksum", scapy_packet[TCP].chksum)

scapy_frame = raw(scapy_packet)
print(len(scapy_frame), "bytes:", scapy_frame.hex(" "))
print("identical to your own build:", scapy_frame == own_build)

built_packet = Ether(scapy_frame)
print("after the build:", "IPv4 len", built_packet[IP].len, "IPv4 chksum", hex(built_packet[IP].chksum),
      "TCP chksum", hex(built_packet[TCP].chksum))
print("objects equal:", built_packet == scapy_packet)
```

```text
(.venv) $ ls -l ~/cyberlabs/Module1-Network-Attacks-and-Defense/Session1/built_frame.bin
-rw-rw-r-- 1 yasser yasser 59 Nov 26 00:13 /home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session1/built_frame.bin
(.venv) $ python3 rebuild_frame.py ~/cyberlabs/Module1-Network-Attacks-and-Defense/Session1/built_frame.bin
before the build: IPv4 len None IPv4 chksum None TCP chksum None
59 bytes: 08 00 27 ab cd ef 08 00 27 12 34 56 08 00 45 00 00 2d 1c 46 40 00 40 06 08 7d 0a 00 00 04 0a 00 02 05 c3 50 00 50 00 1a 2b 3c 00 e5 f6 a7 50 18 ff ff 6f 69 00 00 68 65 6c 6c 6f
identical to your own build: True
after the build: IPv4 len 45 IPv4 chksum 0x87d TCP chksum 0x6f69
objects equal: False
```

![ex1](screenshots/ex1.png)

1. The line printed after the build.
   - **1a.** Total length **45**.
   - **1b.** IPv4 checksum **`0x87d`** (`0x087d`).
   - **1c.** TCP checksum **`0x6f69`**.
2. The last line.
   - **2a.** **`False`**. The bytes are identical, but the objects are not equal: `scapy_packet` still holds `None` in its computed fields (`len`, both `chksum`s) and a `bytes` payload, while `built_packet` was dissected from bytes, so it holds the computed values and a `Raw` layer. Scapy compares the objects field by field, not their bytes.

---

## Exercise 2: Dissect a Frame From Its Bytes

```python
# @starter dissect_frame.py
"""dissect_frame.py: dissect one captured frame and read its fields by layer"""
import sys

from scapy.all import Ether, IP, IPv6, UDP, Raw, Padding

if len(sys.argv) != 2:
    sys.exit("usage: python3 dissect_frame.py FRAME_FILE")
with open(sys.argv[1], "rb") as capture:
    frame_bytes = capture.read()

frame = Ether(frame_bytes)
print(len(frame_bytes), "bytes:", frame.summary())

if IPv6 in frame:
    print("IPv6", frame[IPv6].src, ">", frame[IPv6].dst, "hop limit", frame[IPv6].hlim,
          "payload length", frame[IPv6].plen)
if IP in frame:
    print("IPv4", frame[IP].src, ">", frame[IP].dst, "TTL", frame[IP].ttl,
          "total length", frame[IP].len)

if UDP in frame:
    print("UDP", frame[UDP].sport, ">", frame[UDP].dport, "length", frame[UDP].len)
if Raw in frame:
    print("data:", frame[Raw].load)
if Padding in frame:
    print("padding:", len(frame[Padding].load), "bytes")
```

```text
(.venv) $ python3 make_frames.py
wrote frame_a.bin: 78 bytes
wrote frame_b.bin: 60 bytes
(.venv) $ python3 dissect_frame.py frame_a.bin
78 bytes: Ether / IPv6 / UDP fd00::4:40000 > fd00::2:5:7777 / Raw
IPv6 fd00::4 > fd00::2:5 hop limit 64 payload length 24
UDP 40000 > 7777 length 24
data: b'sensor=7;temp=21'
(.venv) $ python3 dissect_frame.py frame_b.bin
60 bytes: Ether / IP / UDP 10.0.0.4:40000 > 10.0.2.5:7777 / Raw / Padding
IPv4 10.0.0.4 > 10.0.2.5 TTL 64 total length 30
UDP 40000 > 7777 length 10
data: b'ok'
padding: 16 bytes
```

![ex2](screenshots/ex2.png)

1. `frame_a.bin`.
   - **1a.** `Ether / IPv6 / UDP fd00::4:40000 > fd00::2:5:7777 / Raw`
   - **1b.** Hop limit **64**.
   - **1c.** `b'sensor=7;temp=21'`
2. `frame_b.bin`.
   - **2a.** `Ether / IP / UDP 10.0.0.4:40000 > 10.0.2.5:7777 / Raw / Padding`
   - **2b.** Total length **30**.
   - **2c.** `b'ok'`
   - **2d.** **16** bytes of padding (60 − 14 − 30): the frame was padded to Ethernet's 60-byte minimum, and the IPv4 total length stops the packet before them.

---

## Exercise 3: Probe the Target With `sr1`

```python
# @starter probe.py
"""probe.py: send one ICMP echo request with sr1 and read the reply"""
import sys
import time

from scapy.all import IP, ICMP, Raw, conf, raw, sr1

conf.verb = 0
if len(sys.argv) != 2:
    sys.exit("usage: sudo .venv/bin/python probe.py TARGET_ADDRESS")
target_address = sys.argv[1]

probe_request = IP(dst=target_address) / ICMP(id=0x1234, seq=1) / b"hello"
print("request:", probe_request.summary(), "-", len(raw(probe_request)), "bytes from IPv4 up")

start = time.monotonic()
target_reply = sr1(probe_request, timeout=2)
elapsed = time.monotonic() - start

if target_reply is None:
    print(f"no reply: sr1 returned None after {elapsed:.2f} s")
else:
    print(f"reply after {elapsed:.2f} s:", target_reply.summary())
    print("from", target_reply[IP].src, "to", target_reply[IP].dst)
    print("ICMP type", target_reply[ICMP].type, "identifier", hex(target_reply[ICMP].id),
          "sequence", target_reply[ICMP].seq)
    print("data:", target_reply[Raw].load)
    print("answers the request:", target_reply.answers(probe_request))
```

**Without privilege:**

```text
(.venv) $ python3 probe.py 10.10.3.10
request: IP / ICMP 10.10.3.1 > 10.10.3.10 echo-request 0 / Raw - 33 bytes from IPv4 up
Traceback (most recent call last):
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session3/probe.py", line 17, in <module>
    target_reply = sr1(probe_request, timeout=2)
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session3/.venv/lib/python3.14/site-packages/scapy/sendrecv.py", line 728, in sr1
    ans, _ = sr(*args, **kargs)
             ~~^^^^^^^^^^^^^^^^
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session3/.venv/lib/python3.14/site-packages/scapy/sendrecv.py", line 710, in sr
    s = iface.l3socket(ipv6)(
        promisc=promisc, filter=filter,
        iface=iface, nofilter=nofilter,
    )
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session3/.venv/lib/python3.14/site-packages/scapy/arch/linux/__init__.py", line 328, in __init__
    super(L3PacketSocket, self).__init__(
    ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~^
        iface=iface,
        ^^^^^^^^^^^^
    ...<4 lines>...
        monitor=monitor,
        ^^^^^^^^^^^^^^^^
    )
    ^
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session3/.venv/lib/python3.14/site-packages/scapy/arch/linux/__init__.py", line 219, in __init__
    self.ins = socket.socket(
               ~~~~~~~~~~~~~^
        socket.AF_PACKET, socket.SOCK_RAW, socket.htons(type))
        ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/python/current/lib/python3.14/socket.py", line 236, in __init__
    _socket.socket.__init__(self, family, type, proto, fileno)
    ~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
PermissionError: [Errno 1] Operation not permitted
```

**Under `sudo`, against the target and against `10.10.3.99`:**

```text
(.venv) $ sudo .venv/bin/python probe.py 10.10.3.10
request: IP / ICMP 10.10.3.1 > 10.10.3.10 echo-request 0 / Raw - 33 bytes from IPv4 up
reply after 0.02 s: IP / ICMP 10.10.3.10 > 10.10.3.1 echo-reply 0 / Raw
from 10.10.3.10 to 10.10.3.1
ICMP type 0 identifier 0x1234 sequence 1
data: b'hello'
answers the request: 1
(.venv) $ sudo .venv/bin/python probe.py 10.10.3.99
request: IP / ICMP 10.10.3.1 > 10.10.3.99 echo-request 0 / Raw - 33 bytes from IPv4 up
WARNING: MAC address to reach destination not found. Using broadcast.
no reply: sr1 returned None after 4.03 s
```

![ex3-sudo](screenshots/ex3-sudo.png)

1. The run without privilege.
   - **1a.** `PermissionError: [Errno 1] Operation not permitted`
2. The run against the target.
   - **2a.** `IP / ICMP 10.10.3.10 > 10.10.3.1 echo-reply 0 / Raw`
   - **2b.** `answers()` returned **`1`**: true, the reply's addresses are the request's reversed and it repeats identifier `0x1234` and sequence 1.
3. The run against `10.10.3.99`.
   - **3a.** `no reply: sr1 returned None after 4.04 s`

---

## Exercise 4: Capture an Exchange and Save It as pcap

```python
# @starter capture_echo.py
"""capture_echo.py: capture three echo exchanges, print a line per packet, save and reload them"""
import sys
import threading

from scapy.all import IP, ICMP, AsyncSniffer, conf, raw, rdpcap, sr, wrpcap

conf.verb = 0
if len(sys.argv) != 3:
    sys.exit("usage: sudo .venv/bin/python capture_echo.py INTERFACE TARGET_ADDRESS")
interface, target_address = sys.argv[1], sys.argv[2]


def show(packet):
    """Called on each captured packet: its return value is printed."""
    return f"{packet[IP].src} > {packet[IP].dst} type {packet[ICMP].type} seq {packet[ICMP].seq}"


sniffer_ready = threading.Event()
sniffer = AsyncSniffer(iface=interface, filter="icmp", prn=show,
                       started_callback=sniffer_ready.set)
sniffer.start()
sniffer_ready.wait()

probe_requests = [IP(dst=target_address) / ICMP(id=0x1234, seq=n) / b"hello" for n in (1, 2, 3)]
answered, unanswered = sr(probe_requests, timeout=2)
print("answered", len(answered), "unanswered", len(unanswered))

captured = sniffer.stop()
print("captured", captured)

wrpcap("echo3.pcap", captured)
read_back = rdpcap("echo3.pcap")
print("wrote echo3.pcap")
print("read back", read_back)
print("same bytes:", [raw(sent) == raw(loaded) for sent, loaded in zip(captured, read_back)])
```

```text
(.venv) $ sudo .venv/bin/python capture_echo.py m1s3-lab 10.10.3.10
10.10.3.1 > 10.10.3.10 type 8 seq 1
10.10.3.10 > 10.10.3.1 type 0 seq 1
10.10.3.1 > 10.10.3.10 type 8 seq 2
10.10.3.10 > 10.10.3.1 type 0 seq 2
10.10.3.1 > 10.10.3.10 type 8 seq 3
10.10.3.10 > 10.10.3.1 type 0 seq 3
answered 3 unanswered 0
captured <Sniffed: TCP:0 UDP:0 ICMP:6 Other:0>
wrote echo3.pcap
read back <echo3.pcap: TCP:0 UDP:0 ICMP:6 Other:0>
same bytes: [True, True, True, True, True, True]
(.venv) $ sudo tcpdump -r echo3.pcap -nn
reading from file echo3.pcap, link-type EN10MB (Ethernet), snapshot length 65535
00:14:40.524548 IP 10.10.3.1 > 10.10.3.10: ICMP echo request, id 4660, seq 1, length 13
00:14:40.524588 IP 10.10.3.10 > 10.10.3.1: ICMP echo reply, id 4660, seq 1, length 13
00:14:40.526202 IP 10.10.3.1 > 10.10.3.10: ICMP echo request, id 4660, seq 2, length 13
00:14:40.526223 IP 10.10.3.10 > 10.10.3.1: ICMP echo reply, id 4660, seq 2, length 13
00:14:40.527578 IP 10.10.3.1 > 10.10.3.10: ICMP echo request, id 4660, seq 3, length 13
00:14:40.527595 IP 10.10.3.10 > 10.10.3.1: ICMP echo reply, id 4660, seq 3, length 13
```

![ex4](screenshots/ex4.png)

1. The capture.
   - **1a.** **6** lines: three requests and three replies.
   - **1b.** `10.10.3.10 > 10.10.3.1 type 0 seq 2`
   - **1c.** `captured <Sniffed: TCP:0 UDP:0 ICMP:6 Other:0>`
2. The pcap file.
   - **2a.** `same bytes: [True, True, True, True, True, True]`
   - **2b.** Identifier **4660** (`0x1234`).

---

## Choice Exercises (all three done; at least one required)

### Exercise 5: `send` and `sendp`: The Same Bytes on the Wire

```python
"""send_both.py: send one packet with send and with sendp, capture both, compare the bytes"""
import sys
import threading

from scapy.all import Ether, IP, TCP, AsyncSniffer, conf, raw, send, sendp

conf.verb = 0
if len(sys.argv) != 4:
    sys.exit("usage: sudo .venv/bin/python send_both.py INTERFACE TARGET_ADDRESS TARGET_MAC")
interface, target_address, target_mac = sys.argv[1:4]

SEQ, ACK = 0x001A2B3C, 0x00E5F6A7
packet = (IP(dst=target_address, id=0x1C46, flags="DF")
          / TCP(sport=50000, dport=80, seq=SEQ, ack=ACK, flags="PA", window=0xFFFF)
          / b"hello")

ready = threading.Event()
sniffer = AsyncSniffer(iface=interface, filter=f"tcp and dst host {target_address} and dst port 80",
                       count=2, started_callback=ready.set)
sniffer.start()
ready.wait()

send(packet)                                               # layer 3: Scapy writes Ethernet
sendp(Ether(dst=target_mac) / packet, iface=interface)     # layer 2: the frame as written

sniffer.join(timeout=5)                                    # count=2 ends it; 5 s at most
captured = sniffer.stop() if sniffer.running else sniffer.results
for name, frame in zip(("send ", "sendp"), captured):
    print(f"{name}: {len(frame)} bytes  {frame.summary()}")
if len(captured) == 2:
    print("identical bytes:", raw(captured[0]) == raw(captured[1]))
else:
    print(f"captured {len(captured)} frames, expected 2")
```

```text
(.venv) $ sudo .venv/bin/python send_both.py m1s3-lab 10.10.3.10 02:42:0a:0a:03:0a
send : 59 bytes  Ether / IP / TCP 10.10.3.1:50000 > 10.10.3.10:http PA / Raw
sendp: 59 bytes  Ether / IP / TCP 10.10.3.1:50000 > 10.10.3.10:http PA / Raw
identical bytes: True
```

![ex5](screenshots/ex5.png)

- **1a.** **Yes**, identical: both frames are 59 bytes and `identical bytes: True`. `send` looked up the route and the target's MAC and wrote the Ethernet header itself; `sendp` sent the `Ether(dst=target MAC)` frame as written, and both produced the same bytes.

### Exercise 6: Timeouts and Retries Against a Silent Address

```python
"""retries.py: time sr with timeout=1 and retry=2 against each address given"""
import sys
import time

from scapy.all import IP, ICMP, conf, sr

conf.verb = 0
if len(sys.argv) < 2:
    sys.exit("usage: sudo .venv/bin/python retries.py ADDRESS [ADDRESS ...]")

for address in sys.argv[1:]:
    start = time.monotonic()
    answered, unanswered = sr(IP(dst=address) / ICMP(id=0x1357, seq=1), timeout=1, retry=2)
    elapsed = time.monotonic() - start
    print(f"{address}: answered {len(answered)}, unanswered {len(unanswered)}, {elapsed:.2f} s")
```

```text
(.venv) $ sudo .venv/bin/python retries.py 10.10.3.10 10.10.3.99
10.10.3.10: answered 1, unanswered 0, 0.02 s
WARNING: MAC address to reach destination not found. Using broadcast.
WARNING: MAC address to reach destination not found. Using broadcast.
WARNING: MAC address to reach destination not found. Using broadcast.
10.10.3.99: answered 0, unanswered 1, 9.06 s
```

![ex6](screenshots/ex6.png)

- **1a.** **0.02 s** for `10.10.3.10`: the reply came at once.
- **1b.** **9.05 s** for `10.10.3.99`: three rounds (the first send plus `retry=2`), each paying for a failed MAC lookup and then waiting the 1-second timeout.
- **1c.** **3** `WARNING` lines, one per round's failed MAC lookup.

### Exercise 7: An Explicit Value Overrides the Binding

```python
"""override.py: the same TCP bytes under nh=6 (the binding) and nh=17 (set by hand)"""
from scapy.all import IPv6, TCP, UDP, Raw, raw

SEQ, ACK = 0x001A2B3C, 0x00E5F6A7
segment = TCP(sport=50000, dport=80, seq=SEQ, ack=ACK, flags="PA", window=0xFFFF) / b"hello"

bound = raw(IPv6(src="fd00::4", dst="fd00::2:5") / segment)
forced = raw(IPv6(src="fd00::4", dst="fd00::2:5", nh=17) / segment)

for name, data in (("binding", bound), ("nh=17", forced)):
    packet = IPv6(data)
    print(f"{name}: next header {packet[IPv6].nh}, {len(data)} bytes, {packet.summary()}")
    if UDP in packet:
        kept = len(packet[Raw].load) if Raw in packet else 0
        print(f"  read as UDP: length field {packet[UDP].len}, {kept} bytes kept as data")

print("bytes after the 40-byte IPv6 header identical:", bound[40:] == forced[40:])
```

```text
(.venv) $ python3 override.py
binding: next header 6, 65 bytes, IPv6 / TCP fd00::4:50000 > fd00::2:5:http PA / Raw
nh=17: next header 17, 65 bytes, IPv6 / UDP fd00::4:50000 > fd00::2:5:80 / Raw
  read as UDP: length field 26, 17 bytes kept as data
bytes after the 40-byte IPv6 header identical: True
```

![ex7](screenshots/ex7.png)

- **1a.** `IPv6 / UDP fd00::4:50000 > fd00::2:5:80 / Raw`
- **1b.** UDP length field **26**: the bytes in the UDP length position are the first two bytes of TCP's sequence number (`00 1a` = 26). That length claims 18 bytes of data, but the 25-byte segment leaves only 17 after the 8 "UDP header" bytes, so Scapy kept **17** as data. The bytes after the IPv6 header are identical in both builds: only `nh` changed how they are read.

---

## CTF Challenge 1: Rebuild the Message the Receiver Accepted

**`ctf_service.py`** is the guide's sender, saved as given.

**Step 1: the summaries (left) while the sender runs (right):**

```text
(.venv) $ sudo .venv/bin/python -c "from scapy.all import sniff; sniff(iface='m1s3-lab', filter='tcp port 31337', prn=lambda p: p.summary(), timeout=15)"
Ether / IP / TCP 10.10.3.1:40404 > 10.10.3.10:31337 PA / Raw
Ether / IP / TCP 10.10.3.10:31337 > 10.10.3.1:40404 R
Ether / IP / TCP 10.10.3.1:40404 > 10.10.3.10:31337 PA / Raw
Ether / IP / TCP 10.10.3.10:31337 > 10.10.3.1:40404 R
Ether / IP / TCP 10.10.3.1:40404 > 10.10.3.10:31337 PA / Raw
Ether / IP / TCP 10.10.3.1:40404 > 10.10.3.10:31337 PA / Raw
Ether / IP / TCP 10.10.3.10:31337 > 10.10.3.1:40404 R
Ether / IP / TCP 10.10.3.1:40404 > 10.10.3.10:31337 PA / Raw
Ether / IP / TCP 10.10.3.10:31337 > 10.10.3.1:40404 R
Ether / IP / TCP 10.10.3.1:40404 > 10.10.3.10:31337 PA / Raw
Ether / IP / TCP 10.10.3.1:40404 > 10.10.3.10:31337 PA / Raw
Ether / IP / TCP 10.10.3.10:31337 > 10.10.3.1:40404 R
Ether / IP / TCP 10.10.3.1:40404 > 10.10.3.10:31337 PA / Raw
Ether / IP / TCP 10.10.3.1:40404 > 10.10.3.10:31337 PA / Raw
Ether / IP / TCP 10.10.3.10:31337 > 10.10.3.1:40404 R
Ether / IP / TCP 10.10.3.1:40404 > 10.10.3.10:31337 PA / Raw
Ether / IP / TCP 10.10.3.10:31337 > 10.10.3.1:40404 R
Ether / IP / TCP 10.10.3.1:40404 > 10.10.3.10:31337 PA / Raw
Ether / IP / TCP 10.10.3.1:40404 > 10.10.3.10:31337 PA / Raw
Ether / IP / TCP 10.10.3.1:40404 > 10.10.3.10:31337 PA / Raw
Ether / IP / TCP 10.10.3.1:40404 > 10.10.3.10:31337 PA / Raw
```

![ctf-step1](screenshots/ctf-step1.png)

**Step 2: the solver:**

```python
"""solve1.py: keep the segments whose TCP checksum verifies, order them, and read the message"""
from scapy.all import IP, TCP, conf, raw, sniff

conf.verb = 0
TARGET, PORT = "10.10.3.10", 31337

print("capturing for 20 s: start ctf_service.py in the other terminal now")
captured = sniff(iface="m1s3-lab", filter=f"tcp port {PORT} and host {TARGET}", timeout=20)

kept = []
resets = 0
for packet in captured:
    if IP not in packet or TCP not in packet:
        continue
    segment = packet[TCP]
    if packet[IP].src == TARGET and "R" in segment.flags:
        resets += 1
        continue
    if packet[IP].dst != TARGET or segment.dport != PORT:
        continue
    # Rebuild a copy with the checksum cleared, so the build computes the right one.
    check = packet[IP].copy()
    check[TCP].chksum = None
    computed = IP(raw(check))[TCP].chksum
    data = bytes(segment.payload)
    verifies = computed == segment.chksum
    print(f"seq {segment.seq}  len {len(data)}  chksum {segment.chksum:#06x}  "
          f"computed {computed:#06x}  {'verifies' if verifies else 'FAILS'}")
    if verifies:
        kept.append((segment.seq, data))

message = b"".join(data for _, data in sorted(kept))
print(f"kept {len(kept)} segments, target sent {resets} RSTs from port {PORT}")
print("flag:", message.decode())
```

**The solver's output (left pane) and the sender (right pane):**

```text
(.venv) $ sudo .venv/bin/python solve1.py
capturing for 20 s: start ctf_service.py in the other terminal now
seq 1009  len 4  chksum 0xc598  computed 0xc598  verifies
seq 1000  len 4  chksum 0xd1f0  computed 0xd1f0  verifies
seq 1009  len 4  chksum 0x9edc  computed 0x91d3  FAILS
seq 1026  len 5  chksum 0x3d7f  computed 0x3d7f  verifies
seq 1022  len 4  chksum 0x8597  computed 0x8597  verifies
seq 1026  len 5  chksum 0x4a91  computed 0x459e  FAILS
seq 1013  len 4  chksum 0xc89f  computed 0xc89f  verifies
seq 1022  len 4  chksum 0x7fa9  computed 0x70a6  FAILS
seq 1004  len 5  chksum 0xf6e1  computed 0xf6e1  verifies
seq 1017  len 5  chksum 0x4ad7  computed 0x4ad7  verifies
seq 1004  len 5  chksum 0x49d7  computed 0x46d8  FAILS
seq 1000  len 4  chksum 0xdeff  computed 0xd1f0  FAILS
seq 1013  len 4  chksum 0x8faf  computed 0x80a0  FAILS
seq 1017  len 5  chksum 0x999f  computed 0x9690  FAILS
kept 7 segments, target sent 7 RSTs from port 31337
flag: FLAG{0nly_v4l1d_s3gm3nts_c0unt}
```

```text
(.venv) $ sudo .venv/bin/python ctf_service.py 10.10.3.10
sending 15 segments to 10.10.3.10
sent
```

![ctf-solve](screenshots/ctf-solve.png)

**Flag:** `FLAG{0nly_v4l1d_s3gm3nts_c0unt}`

**Approach:** capture the burst with a BPF filter for port 31337 and the target, verify each segment's TCP checksum by rebuilding a copy with `chksum = None` and comparing, keep only the segments that verify, sort them by sequence number and join their data; the count of the target's RSTs (7) equals the number of segments kept (7), confirming the receiver accepted exactly those.

---

## Anything that failed

- `send_both.py` first crashed with `ValueError: 'timeout' isn't supported with AsyncSniffer. Use join(timeout=1)`: Scapy 2.8.0's `AsyncSniffer` refuses a `timeout` argument. The fix was to drop it and call `sniffer.join(timeout=5)` instead; the run above is the fixed version.
- The lab ran in a GitHub Codespace instead of Kali, so the gateway's MAC and the timings differ from the guide's transcripts.

## AI Assistance

- **Tool:** Claude (Anthropic), via Claude Code.
- **What it did:** set up the lab environment, assisted through code implementations, and drafted the answers.
- **What I did myself:** prompting, implementation, running the code, and taking screenshots from outputs.
