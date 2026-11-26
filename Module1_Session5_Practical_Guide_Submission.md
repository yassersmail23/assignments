# Module 1 · Session 5 — Practical Guide Submission

## Building a Packet Sniffer and Traffic Analysis

**Name:** Yasser Mohamed Ismail

**Date:** 26 November 2026

> **Run environment.** Every run below was made as the user `yasser` in a GitHub Codespace (Ubuntu 24.04, Python 3.14, Docker 29, Ubuntu's tcpdump, tshark and Wireshark) standing in for the Kali VM, in `~/cyberlabs/Module1-Network-Attacks-and-Defense/Session5`. The lab is the guide's own `lab/compose.yaml`: bridge `lab0` on `10.10.3.0/24`, this machine `10.10.3.1`, the target `10.10.3.10` / `02:42:0a:0a:03:0a`, the sender `10.10.3.20` / `02:42:0a:0a:03:14`. Wireshark ran on a virtual X display. Prompts are shortened to `$`. See **AI Assistance** at the end.

---

## Setup

```text
$ cd ~/cyberlabs/Module1-Network-Attacks-and-Defense/Session4/lab
$ docker compose down 2>&1 | tail -4
 Container netlab-target-1 Removing 
 Container netlab-target-1 Removed 
 Network netlab_lab Removing 
 Network netlab_lab Removed 
$ cd /home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session5
```

**`lab/compose.yaml`:**

```yaml
# @infra compose.yaml
# @expect from lab/: "docker compose up -d" starts netlab-target-1 and netlab-sender-1, the bridge lab0 holds 10.10.3.1/24, and 10.10.3.10 and 10.10.3.20 answer ping
name: netlab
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
  sender:
    image: alpine:3.24
    hostname: sender
    init: true
    command: ["sleep", "infinity"]
    networks:
      lab:
        ipv4_address: 10.10.3.20
        mac_address: "02:42:0a:0a:03:14"
networks:
  lab:
    driver: bridge
    driver_opts:
      com.docker.network.bridge.name: lab0
    ipam:
      config:
        - subnet: 10.10.3.0/24
          gateway: 10.10.3.1
```

```text
$ mkdir -p lab
$ cd lab
$ docker compose up -d 2>&1 | tail -8
 Container netlab-sender-1 Creating 
 Container netlab-target-1 Creating 
 Container netlab-sender-1 Created 
 Container netlab-target-1 Created 
 Container netlab-target-1 Starting 
 Container netlab-sender-1 Starting 
 Container netlab-target-1 Started 
 Container netlab-sender-1 Started 
$ docker compose ps
NAME              IMAGE         COMMAND            SERVICE   CREATED        STATUS                  PORTS
netlab-sender-1   alpine:3.24   "sleep infinity"   sender    1 second ago   Up Less than a second   
netlab-target-1   alpine:3.24   "sleep infinity"   target    1 second ago   Up Less than a second   
$ ip -br -4 addr show lab0
lab0             UP             10.10.3.1/24 
$ ping -c 2 10.10.3.10
PING 10.10.3.10 (10.10.3.10) 56(84) bytes of data.
64 bytes from 10.10.3.10: icmp_seq=1 ttl=64 time=0.091 ms
64 bytes from 10.10.3.10: icmp_seq=2 ttl=64 time=0.042 ms

--- 10.10.3.10 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1038ms
rtt min/avg/max/mdev = 0.042/0.066/0.091/0.024 ms
$ ping -c 2 10.10.3.20
PING 10.10.3.20 (10.10.3.20) 56(84) bytes of data.
64 bytes from 10.10.3.20: icmp_seq=1 ttl=64 time=0.088 ms
64 bytes from 10.10.3.20: icmp_seq=2 ttl=64 time=0.047 ms

--- 10.10.3.20 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1048ms
rtt min/avg/max/mdev = 0.047/0.067/0.088/0.020 ms
$ cd ..
```

**The reference frame and the backup file** (both hashes are the guide's):

```text
$ python3 make_ref_frame.py
wrote ref_frame.bin: 59 bytes
$ python3 make_backup.py
3043 bytes written to inventory.conf
$ sha256sum ref_frame.bin inventory.conf
fc5464408a36477cbb15dd2534ba346bc95825b398c50a363a3669d400b6fa96  ref_frame.bin
25475a82a35fdd78bbfbbed72faa5e95a5408a206dd1b7d4c3684f24debb2039  inventory.conf
```

**`transfer.sh`** is the guide's script, saved as given:

```text
$ ./transfer.sh
sent:     25475a82a35fdd78bbfbbed72faa5e95a5408a206dd1b7d4c3684f24debb2039  /root/inventory.conf
received: 25475a82a35fdd78bbfbbed72faa5e95a5408a206dd1b7d4c3684f24debb2039  /root/received.conf
```

---

## Exercise 1: The Capture Loop and the Packet Type

**`sniffer.py` as Exercise 1 completes it:**

```python
#!/usr/bin/env python3
# @starter sniffer.py   (Exercise 1 version: paste this for Exercise 1; sniffer.py is the finished tool)
import argparse
import socket

parser = argparse.ArgumentParser(description="Print every frame that crosses one interface.")
parser.add_argument("-i", dest="interface", required=True, help="interface to capture on")
parser.add_argument("-c", dest="count", type=int, default=0, help="stop after COUNT frames")
args = parser.parse_args()

sniffer_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(socket.ETH_P_ALL))
sniffer_socket.bind((args.interface, 0))

frames_seen = 0
while args.count == 0 or frames_seen < args.count:
    frame, address = sniffer_socket.recvfrom(65535)
    frames_seen += 1
    interface, ethertype, packet_type, hardware_type, source_mac = address
    print(f"{frames_seen:2}  {len(frame):4} bytes  type {packet_type}  "
          f"EtherType {ethertype:#06x}  from {source_mac.hex(':')}")
sniffer_socket.close()
```

**Step 2: help, without `sudo`, and without `-i`:**

```text
$ python3 sniffer.py -h
usage: sniffer.py [-h] -i INTERFACE [-c COUNT]

Print every frame that crosses one interface.

options:
  -h, --help    show this help message and exit
  -i INTERFACE  interface to capture on
  -c COUNT      stop after COUNT frames
$ python3 sniffer.py -i lab0 -c 4
Traceback (most recent call last):
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session5/sniffer.py", line 11, in <module>
    sniffer_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(socket.ETH_P_ALL))
  File "/usr/local/python/current/lib/python3.14/socket.py", line 236, in __init__
    _socket.socket.__init__(self, family, type, proto, fileno)
    ~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
PermissionError: [Errno 1] Operation not permitted
$ python3 sniffer.py
usage: sniffer.py [-h] -i INTERFACE [-c COUNT]
sniffer.py: error: the following arguments are required: -i
```

**Step 3: the sniffer (left) and the ping (right):**

```text
$ sudo python3 sniffer.py -i lab0 -c 4
 1    98 bytes  type 4  EtherType 0x0800  from 62:f2:82:2a:e2:ed
 2    98 bytes  type 0  EtherType 0x0800  from 02:42:0a:0a:03:0a
 3    98 bytes  type 4  EtherType 0x0800  from 62:f2:82:2a:e2:ed
 4    98 bytes  type 0  EtherType 0x0800  from 02:42:0a:0a:03:0a
```

```text
$ ping -c 2 10.10.3.10
PING 10.10.3.10 (10.10.3.10) 56(84) bytes of data.
64 bytes from 10.10.3.10: icmp_seq=1 ttl=64 time=0.070 ms
64 bytes from 10.10.3.10: icmp_seq=2 ttl=64 time=0.077 ms

--- 10.10.3.10 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1000ms
rtt min/avg/max/mdev = 0.070/0.073/0.077/0.003 ms
$ ip -br link show lab0
lab0             UP             62:f2:82:2a:e2:ed <BROADCAST,MULTICAST,UP,LOWER_UP> 
```

![ex1-step3](screenshots/ex1-step3.png)

**Step 4: tcpdump on the same traffic:**

```text
$ sudo tcpdump -i lab0 -n -c 4
libibverbs: Warning: couldn't open config directory '/etc/libibverbs.d'.
tcpdump: verbose output suppressed, use -v[v]... for full protocol decode
listening on lab0, link-type EN10MB (Ethernet), snapshot length 262144 bytes
00:28:23.625169 IP 10.10.3.1 > 10.10.3.10: ICMP echo request, id 25, seq 1, length 64
00:28:23.625200 IP 10.10.3.10 > 10.10.3.1: ICMP echo reply, id 25, seq 1, length 64
00:28:24.645316 IP 10.10.3.1 > 10.10.3.10: ICMP echo request, id 25, seq 2, length 64
00:28:24.645344 IP 10.10.3.10 > 10.10.3.1: ICMP echo reply, id 25, seq 2, length 64
4 packets captured
4 packets received by filter
0 packets dropped by kernel
```

**Step 5: stopped with Ctrl+C:**

```text
$ sudo python3 sniffer.py -i lab0
 1    98 bytes  type 4  EtherType 0x0800  from 62:f2:82:2a:e2:ed
 2    98 bytes  type 0  EtherType 0x0800  from 02:42:0a:0a:03:0a
 3    98 bytes  type 4  EtherType 0x0800  from 62:f2:82:2a:e2:ed
 4    98 bytes  type 0  EtherType 0x0800  from 02:42:0a:0a:03:0a
^CTraceback (most recent call last):
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session5/sniffer.py", line 16, in <module>
    frame, address = sniffer_socket.recvfrom(65535)
                     ~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^
KeyboardInterrupt

```

1. The run without `sudo`.
   - **1a.** `PermissionError: [Errno 1] Operation not permitted`
2. The four frames.
   - **2a.** The echo request: packet type **4** (sent by this host).
   - **2b.** The echo reply: packet type **0** (addressed to this host).
   - **2c.** `62:f2:82:2a:e2:ed`, the MAC of **`lab0`**, this machine's side of the bridge (`ip -br link show lab0`): the request is a frame this machine sent.
3. tcpdump.
   - **3a.** ICMP identifier **25**.
4. Short answers.
   - **Q1.** The **packet type**. The frame's bytes carry the EtherType and the MACs, but nothing in them says whether this host sent the frame, received it, or merely saw it; the kernel knows and adds it. A sniffer needs it to tell its own machine's outgoing traffic from incoming, and, in promiscuous mode, from frames between other hosts.
   - **Q2.** A packet socket needs `CAP_NET_RAW`, which a normal process lacks. Any program holding it receives a copy of every frame that crosses the interfaces it binds, other programs' and other users' traffic included, cleartext passwords and all.

---

## Exercise 2: Parse the Header Chain, Then Check Every Length

```python
# @starter parse.py
import ipaddress
import struct


def parse_ethernet(frame, offset):
    if len(frame) - offset < 14:
        return "Ethernet header cut short", None, None
    destination_mac, source_mac, ethertype = struct.unpack_from("!6s6sH", frame, offset)
    text = f"{source_mac.hex(':')} > {destination_mac.hex(':')}"
    return text, ethertype, offset + 14


def parse_ipv4(frame, offset):
    if len(frame) - offset < 20:
        return "IPv4 header cut short", None, None, None
    (version_ihl, _, total_length, _, _, ttl, protocol, _,
     source, destination) = struct.unpack_from("!BBHHHBBH4s4s", frame, offset)
    header_length = (version_ihl & 0x0F) * 4
    text = f"IPv4 {ipaddress.ip_address(source)} > {ipaddress.ip_address(destination)} ttl {ttl}"
    return text, protocol, offset + header_length, offset + total_length


def parse_ipv6(frame, offset):
    if len(frame) - offset < 40:
        return "IPv6 header cut short", None, None, None
    (_, payload_length, next_header, hop_limit,
     source, destination) = struct.unpack_from("!IHBB16s16s", frame, offset)
    text = f"IPv6 {ipaddress.ip_address(source)} > {ipaddress.ip_address(destination)} hop limit {hop_limit}"
    return text, next_header, offset + 40, offset + 40 + payload_length


def payload_text(frame, payload_start, packet_end):
    claimed = packet_end - payload_start
    held = min(packet_end, len(frame)) - payload_start
    if held < claimed:
        return f"payload {held} of {claimed}, cut short"
    return f"payload {claimed}"


def parse_tcp(frame, offset, packet_end):
    if len(frame) - offset < 20:
        return "TCP header cut short"
    (source_port, destination_port, sequence, _,
     offset_byte, flags, _, _, _) = struct.unpack_from("!HHLLBBHHH", frame, offset)
    payload_start = offset + (offset_byte >> 4) * 4
    return (f"TCP {source_port} > {destination_port} flags {flags:#04x} seq {sequence} "
            + payload_text(frame, payload_start, packet_end))


def parse_udp(frame, offset, packet_end):
    if len(frame) - offset < 8:
        return "UDP header cut short"
    source_port, destination_port, _, _ = struct.unpack_from("!HHHH", frame, offset)
    return f"UDP {source_port} > {destination_port} " + payload_text(frame, offset + 8, packet_end)


def parse_icmp(frame, offset, packet_end):
    if len(frame) - offset < 8:
        return "ICMP header cut short"
    icmp_type, _, _, identifier, sequence = struct.unpack_from("!BBHHH", frame, offset)
    if icmp_type == 8:
        return f"ICMP echo request id {identifier} seq {sequence}"
    if icmp_type == 0:
        return f"ICMP echo reply id {identifier} seq {sequence}"
    return f"ICMP type {icmp_type}, not parsed"


NETWORK_PARSERS = {0x0800: parse_ipv4, 0x86DD: parse_ipv6}
TRANSPORT_PARSERS = {1: parse_icmp, 6: parse_tcp, 17: parse_udp}


def parse_frame(frame):
    lines = []
    text, ethertype, offset = parse_ethernet(frame, 0)
    lines.append(text)
    if ethertype is None:
        return lines
    if ethertype not in NETWORK_PARSERS:
        lines.append(f"EtherType {ethertype:#06x}, not parsed")
        return lines
    text, protocol, offset, packet_end = NETWORK_PARSERS[ethertype](frame, offset)
    lines.append(text)
    if protocol is None:
        return lines
    if protocol not in TRANSPORT_PARSERS:
        lines.append(f"next protocol {protocol}, not parsed")
        return lines
    lines.append(TRANSPORT_PARSERS[protocol](frame, offset, packet_end))
    return lines
```

**The reference frame, whole and cut short:**

```text
$ python3 parse_file.py ref_frame.bin
59 bytes  08:00:27:12:34:56 > 08:00:27:ab:cd:ef
          IPv4 10.0.0.4 > 10.0.2.5 ttl 64
          TCP 50000 > 80 flags 0x18 seq 1715004 payload 5
$ python3 parse_file.py ref_frame.bin 58
58 bytes  08:00:27:12:34:56 > 08:00:27:ab:cd:ef
          IPv4 10.0.0.4 > 10.0.2.5 ttl 64
          TCP 50000 > 80 flags 0x18 seq 1715004 payload 4 of 5, cut short
$ python3 parse_file.py ref_frame.bin 40
40 bytes  08:00:27:12:34:56 > 08:00:27:ab:cd:ef
          IPv4 10.0.0.4 > 10.0.2.5 ttl 64
          TCP header cut short
$ python3 parse_file.py ref_frame.bin 20
20 bytes  08:00:27:12:34:56 > 08:00:27:ab:cd:ef
          IPv4 header cut short
$ python3 parse_file.py ref_frame.bin 10
10 bytes  Ethernet header cut short
```

![ex2-files](screenshots/ex2-files.png)

**The sniffer calling the parser, two frames of one ping:**

```text
$ sudo python3 sniffer.py -i lab0 -c 2
 1  type 4  62:f2:82:2a:e2:ed > 02:42:0a:0a:03:0a
            IPv4 10.10.3.1 > 10.10.3.10 ttl 64
            ICMP echo request id 28 seq 1
 2  type 0  02:42:0a:0a:03:0a > 62:f2:82:2a:e2:ed
            IPv4 10.10.3.10 > 10.10.3.1 ttl 64
            ICMP echo reply id 28 seq 1
```

![ex2-step3](screenshots/ex2-step3.png)

1. The whole reference frame.
   - **1a.** Flags `0x18` (PSH, ACK).
   - **1b.** **5** payload bytes.
2. The frame cut short.
   - **2a.** `TCP 50000 > 80 flags 0x18 seq 1715004 payload 4 of 5, cut short`
   - **2b.** `TCP header cut short`
3. The live echo exchange.
   - **3a.** Identifier **28**.
4. Short answers.
   - **Q1.** With options the IPv4 header is longer than 20 bytes (IHL above 5); assuming 20 would start reading TCP inside the options, so every port, flag and payload boundary after it would be wrong.
   - **Q2.** `struct.unpack_from` would raise `struct.error` on the 40-byte frame, and the uncaught exception would end the capture loop: any host on the link could stop the sniffer with one short frame. Bytes another host chose must be checked before they are trusted.

---

## Exercise 3: Promiscuous Mode From the Socket

**The finished `sniffer.py`** (Exercises 3 to 6 each add their lines to it: `--promisc` and the membership request for Exercise 3; `compile_filter`, `attach_filter`, `-f` and the open-attach-bind order for Exercise 4; `pcap_file_header`, `pcap_record` and `-w` for Exercise 5; `--flows` for Exercise 6):

```python
#!/usr/bin/env python3
# @starter sniffer.py
import argparse
import ctypes
import socket
import struct
import subprocess
import time

from flows import add_to_flows, print_flows
from parse import parse_frame

SOL_PACKET = 263              # not in Python's socket module: <bits/socket.h>
PACKET_ADD_MEMBERSHIP = 1     # <linux/if_packet.h>
PACKET_MR_PROMISC = 1         # <linux/if_packet.h>
SO_ATTACH_FILTER = 26         # <asm-generic/socket.h>
SNAPSHOT_LENGTH = 65535       # the most one recvfrom returns
PCAP_MAGIC = 0xA1B2C3D4       # pcap-savefile(5): times in microseconds
LINKTYPE_ETHERNET = 1         # every frame starts with an Ethernet header


def compile_filter(expression):
    command = ["tcpdump", "-y", "EN10MB", "-ddd", expression]
    output = subprocess.check_output(command, text=True)
    program = b""
    for line in output.splitlines()[1:]:
        code, jt, jf, k = (int(number) for number in line.split())
        program += struct.pack("HBBI", code, jt, jf, k)
    return program


def attach_filter(sniffer_socket, program):
    instructions = ctypes.create_string_buffer(program)
    fprog = struct.pack("HP", len(program) // 8, ctypes.addressof(instructions))
    sniffer_socket.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)


def pcap_file_header():
    return struct.pack("=IHHIIII", PCAP_MAGIC, 2, 4, 0, 0, SNAPSHOT_LENGTH, LINKTYPE_ETHERNET)


def pcap_record(frame):
    seconds, microseconds = divmod(time.time_ns() // 1000, 1_000_000)
    return struct.pack("=IIII", seconds, microseconds, len(frame), len(frame)) + frame


parser = argparse.ArgumentParser(description="Print every frame that crosses one interface.")
parser.add_argument("-i", dest="interface", required=True, help="interface to capture on")
parser.add_argument("-c", dest="count", type=int, default=0, help="stop after COUNT frames")
parser.add_argument("--promisc", action="store_true", help="also receive frames for other hosts")
parser.add_argument("-f", dest="expression", help="keep only frames that match EXPRESSION")
parser.add_argument("-w", dest="file", help="write the frames to FILE in pcap format")
parser.add_argument("--flows", action="store_true", help="print a table of flows at the end")
args = parser.parse_args()

# Exercise 4: open with protocol 0 (receives nothing), attach the filter, only then bind.
sniffer_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
if args.expression:
    attach_filter(sniffer_socket, compile_filter(args.expression))
sniffer_socket.bind((args.interface, socket.ETH_P_ALL))

# Exercise 3: promiscuous mode, held by this socket until it closes.
if args.promisc:
    interface_index = socket.if_nametoindex(args.interface)
    membership = struct.pack("iHH8s", interface_index, PACKET_MR_PROMISC, 0, b"")
    sniffer_socket.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, membership)

output = None
if args.file:
    output = open(args.file, "wb")
    output.write(pcap_file_header())

flows = {}
frames_seen = frames_skipped = 0
try:
    while args.count == 0 or frames_seen < args.count:
        frame, address = sniffer_socket.recvfrom(SNAPSHOT_LENGTH)
        frames_seen += 1
        if output:
            output.write(pcap_record(frame))
        if args.flows and not add_to_flows(flows, frame, time.time()):
            frames_skipped += 1
        if output or args.flows:
            continue
        lines = parse_frame(frame)
        print(f"{frames_seen:2}  type {address[2]}  {lines[0]}")
        for line in lines[1:]:
            print(" " * 12 + line)
except KeyboardInterrupt:
    pass
sniffer_socket.close()
if output:
    output.close()
    print(f"{frames_seen} frames written to {args.file}")
if args.flows:
    print_flows(flows, frames_skipped)
```

**Step 1: no `--promisc`: the sniffer (left) printed nothing while the transfer ran (right):**

```text
$ sudo python3 sniffer.py -i lab0
^Cyasser@codespaces-46120a:~/cyberlabs/Module1-Network-Attacks-and-Defense/Session5$ 
```

![ex3-step1](screenshots/ex3-step1.png)

**Step 3: `--promisc`:**

```text
$ sudo python3 sniffer.py -i lab0 --promisc
 1  type 3  02:42:0a:0a:03:14 > 02:42:0a:0a:03:0a
            IPv4 10.10.3.20 > 10.10.3.10 ttl 64
            TCP 41231 > 40404 flags 0x02 seq 1381013616 payload 0
 2  type 3  02:42:0a:0a:03:0a > 02:42:0a:0a:03:14
            IPv4 10.10.3.10 > 10.10.3.20 ttl 64
            TCP 40404 > 41231 flags 0x12 seq 3343761032 payload 0
 3  type 3  02:42:0a:0a:03:14 > 02:42:0a:0a:03:0a
            IPv4 10.10.3.20 > 10.10.3.10 ttl 64
            TCP 41231 > 40404 flags 0x10 seq 1381013617 payload 0
 4  type 3  02:42:0a:0a:03:14 > 02:42:0a:0a:03:0a
            IPv4 10.10.3.20 > 10.10.3.10 ttl 64
            TCP 41231 > 40404 flags 0x10 seq 1381013617 payload 1448
 5  type 3  02:42:0a:0a:03:14 > 02:42:0a:0a:03:0a
            IPv4 10.10.3.20 > 10.10.3.10 ttl 64
            TCP 41231 > 40404 flags 0x10 seq 1381015065 payload 1448
 6  type 3  02:42:0a:0a:03:14 > 02:42:0a:0a:03:0a
            IPv4 10.10.3.20 > 10.10.3.10 ttl 64
            TCP 41231 > 40404 flags 0x18 seq 1381016513 payload 147
 7  type 3  02:42:0a:0a:03:0a > 02:42:0a:0a:03:14
            IPv4 10.10.3.10 > 10.10.3.20 ttl 64
            TCP 40404 > 41231 flags 0x10 seq 3343761033 payload 0
 8  type 3  02:42:0a:0a:03:0a > 02:42:0a:0a:03:14
            IPv4 10.10.3.10 > 10.10.3.20 ttl 64
            TCP 40404 > 41231 flags 0x10 seq 3343761033 payload 0
 9  type 3  02:42:0a:0a:03:0a > 02:42:0a:0a:03:14
            IPv4 10.10.3.10 > 10.10.3.20 ttl 64
            TCP 40404 > 41231 flags 0x10 seq 3343761033 payload 0
10  type 3  02:42:0a:0a:03:14 > 02:42:0a:0a:03:0a
            IPv4 10.10.3.20 > 10.10.3.10 ttl 64
            TCP 41231 > 40404 flags 0x11 seq 1381016660 payload 0
11  type 3  02:42:0a:0a:03:0a > 02:42:0a:0a:03:14
            IPv4 10.10.3.10 > 10.10.3.20 ttl 64
            TCP 40404 > 41231 flags 0x10 seq 3343761033 payload 0
12  type 3  02:42:0a:0a:03:0a > 02:42:0a:0a:03:14
            IPv4 10.10.3.10 > 10.10.3.20 ttl 64
            TCP 40404 > 41231 flags 0x11 seq 3343761033 payload 0
13  type 3  02:42:0a:0a:03:14 > 02:42:0a:0a:03:0a
            IPv4 10.10.3.20 > 10.10.3.10 ttl 64
            TCP 41231 > 40404 flags 0x10 seq 1381016661 payload 0
^Cyasser@codespaces-46120a:~/cyberlabs/Module1-Network-Attacks-and-Defense/Session5$ 
```

![ex3-step3](screenshots/ex3-step3.png)

**The counter during and after, and the kernel's log:**

```text
$ ip -d link show lab0 | grep -o 'promiscuity [0-9]*'
promiscuity 1
$ ./transfer.sh
sent:     25475a82a35fdd78bbfbbed72faa5e95a5408a206dd1b7d4c3684f24debb2039  /root/inventory.conf
received: 25475a82a35fdd78bbfbbed72faa5e95a5408a206dd1b7d4c3684f24debb2039  /root/received.conf
$ ip -d link show lab0 | grep -o 'promiscuity [0-9]*'
promiscuity 0
$ sudo journalctl -k --since '-10 min' | grep promiscuous; sudo dmesg 2>/dev/null | grep promiscuous | tail -6
No journal files were found.
[ 3615.554877] vethbaa151d: entered promiscuous mode
[ 3615.676666] veth89320c7: entered promiscuous mode
[ 3646.542866] lab0: entered promiscuous mode
[ 3649.663597] lab0: left promiscuous mode
[ 3685.229724] lab0: entered promiscuous mode
[ 3697.827304] lab0: left promiscuous mode
```

1. Step 1.
   - **1a.** **0** frames.
2. Step 3.
   - **2a.** Packet type **3** (another host's frame).
   - **2b.** **13** frames.
   - **2c.** **1448**, **1448** and **147** bytes: 3043 in all, the whole file.
3. The defender's view.
   - **3a.** `promiscuity 1` while the sniffer ran, `promiscuity 0` after it stopped.
   - **3b.** This machine keeps no journal file, so the kernel log was read with `dmesg`. It holds two pairs for `lab0`: one from **tcpdump** in Exercise 1, Step 4 (tcpdump sets promiscuous mode by default), and one from the sniffer with `--promisc` in this step.
4. Short answers.
   - **Q1.** It proves that some program asked for every frame on `lab0`. It does not prove which program, nor that it is malicious, and a sniffer that never asks for promiscuous mode leaves the counter at 0 while still reading every frame addressed to, sent by, or broadcast to this host.
   - **Q2.** The membership belongs to the socket; when the program exits, the kernel closes the socket and drops everything attached to it, membership included.

---

## Exercise 4: A Kernel Filter by Hand, Then One Compiled by tcpdump

**Step 1:**

```text
$ tcpdump -y EN10MB -d ip
(000) ldh      [12]
(001) jeq      #0x800           jt 2    jf 3
(002) ret      #262144
(003) ret      #0
$ tcpdump -y EN10MB -dd ip
{ 0x28, 0, 0, 0x0000000c },
{ 0x15, 0, 1, 0x00000800 },
{ 0x6, 0, 0, 0x00040000 },
{ 0x6, 0, 0, 0x00000000 },
$ tcpdump -y EN10MB -ddd ip
4
40 0 0 12
21 0 1 2048
6 0 0 262144
6 0 0 0
```

**`ip_only.py`:**

```python
#!/usr/bin/env python3
# @starter ip_only.py
# A filter written by hand: keep IPv4 frames, drop the rest.
import ctypes
import socket
import struct
import sys

SO_ATTACH_FILTER = 26         # not in Python's socket module: <asm-generic/socket.h>

# Copied in order from `tcpdump -y EN10MB -dd ip` (check the last-but-one k against
# your own -dd output: Kali's tcpdump returns 0x40000, 262144 bytes, for a kept frame).
IPV4_ONLY = [
    (0x28, 0, 0, 0x0000000C),   # ldh [12]          load the EtherType
    (0x15, 0, 1, 0x00000800),   # jeq #0x800        IPv4? fall through, else skip one
    (0x06, 0, 0, 0x00040000),   # ret #262144       keep the frame
    (0x06, 0, 0, 0x00000000),   # ret #0            drop it
]
program = b""
for code, jt, jf, k in IPV4_ONLY:
    program += struct.pack("HBBI", code, jt, jf, k)

instructions = ctypes.create_string_buffer(program)
fprog = struct.pack("HP", len(IPV4_ONLY), ctypes.addressof(instructions))
sniffer_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)
sniffer_socket.setsockopt(socket.SOL_SOCKET, SO_ATTACH_FILTER, fprog)
sniffer_socket.bind((sys.argv[1], socket.ETH_P_ALL))
while True:
    frame, address = sniffer_socket.recvfrom(65535)
    ethertype = int.from_bytes(frame[12:14])
    print(f"type {address[2]}  {len(frame)} bytes  EtherType {ethertype:#06x}")
```

**Step 2: the sniffer (left), `ip_only.py` (middle), the ping after a neighbor flush (right):**

```text
yasser@codespaces-46120a:~/cyberlabs/Module1-Network-Attacks-and-Defense/Sessio
$ sudo python3 sniffer.py -i lab0
 1  type 4  62:f2:82:2a:e2:ed > ff:ff:ff:ff:ff:ff
            EtherType 0x0806, not parsed
 2  type 0  02:42:0a:0a:03:0a > 62:f2:82:2a:e2:ed
            EtherType 0x0806, not parsed
 3  type 4  62:f2:82:2a:e2:ed > 02:42:0a:0a:03:0a
            IPv4 10.10.3.1 > 10.10.3.10 ttl 64
            ICMP echo request id 29 seq 1
 4  type 0  02:42:0a:0a:03:0a > 62:f2:82:2a:e2:ed
            IPv4 10.10.3.10 > 10.10.3.1 ttl 64
            ICMP echo reply id 29 seq 1
 5  type 4  62:f2:82:2a:e2:ed > 02:42:0a:0a:03:0a
            IPv4 10.10.3.1 > 10.10.3.10 ttl 64
            ICMP echo request id 29 seq 2
 6  type 0  02:42:0a:0a:03:0a > 62:f2:82:2a:e2:ed
            IPv4 10.10.3.10 > 10.10.3.1 ttl 64
            ICMP echo reply id 29 seq 2
^Cyasser@codespaces-46120a:~/cyberlabs/Module1-Network-Attacks-and-Defense/Session5$ 
```

```text
yasser@codespaces-46120a:~/cyberlabs/Module1-Network-Attack
$ sudo python3 ip_only.py lab0
type 4  98 bytes  EtherType 0x0800
type 0  98 bytes  EtherType 0x0800
type 4  98 bytes  EtherType 0x0800
type 0  98 bytes  EtherType 0x0800
^CTraceback (most recent call last):
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session5/ip_only.py", line 29, in <module>
    frame, address = sniffer_socket.recvfrom(65535)
                     ~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^
KeyboardInterrupt

```

![ex4-step2](screenshots/ex4-step2.png)

**Step 3: the help, the filtered capture, and a typing mistake:**

```text
$ python3 sniffer.py -h
usage: sniffer.py [-h] -i INTERFACE [-c COUNT] [--promisc] [-f EXPRESSION] [-w FILE] [--flows]

Print every frame that crosses one interface.

options:
  -h, --help     show this help message and exit
  -i INTERFACE   interface to capture on
  -c COUNT       stop after COUNT frames
  --promisc      also receive frames for other hosts
  -f EXPRESSION  keep only frames that match EXPRESSION
  -w FILE        write the frames to FILE in pcap format
  --flows        print a table of flows at the end
```

```text
$ sudo python3 sniffer.py -i lab0 --promisc -f 'tcp port 40404'
 1  type 3  02:42:0a:0a:03:14 > 02:42:0a:0a:03:0a
            IPv4 10.10.3.20 > 10.10.3.10 ttl 64
            TCP 34455 > 40404 flags 0x02 seq 3758991450 payload 0
 2  type 3  02:42:0a:0a:03:0a > 02:42:0a:0a:03:14
            IPv4 10.10.3.10 > 10.10.3.20 ttl 64
            TCP 40404 > 34455 flags 0x12 seq 2526681215 payload 0
 3  type 3  02:42:0a:0a:03:14 > 02:42:0a:0a:03:0a
            IPv4 10.10.3.20 > 10.10.3.10 ttl 64
            TCP 34455 > 40404 flags 0x10 seq 3758991451 payload 0
 4  type 3  02:42:0a:0a:03:14 > 02:42:0a:0a:03:0a
            IPv4 10.10.3.20 > 10.10.3.10 ttl 64
            TCP 34455 > 40404 flags 0x10 seq 3758991451 payload 1448
 5  type 3  02:42:0a:0a:03:14 > 02:42:0a:0a:03:0a
            IPv4 10.10.3.20 > 10.10.3.10 ttl 64
            TCP 34455 > 40404 flags 0x10 seq 3758992899 payload 1448
 6  type 3  02:42:0a:0a:03:14 > 02:42:0a:0a:03:0a
            IPv4 10.10.3.20 > 10.10.3.10 ttl 64
            TCP 34455 > 40404 flags 0x18 seq 3758994347 payload 147
 7  type 3  02:42:0a:0a:03:0a > 02:42:0a:0a:03:14
            IPv4 10.10.3.10 > 10.10.3.20 ttl 64
            TCP 40404 > 34455 flags 0x10 seq 2526681216 payload 0
 8  type 3  02:42:0a:0a:03:0a > 02:42:0a:0a:03:14
            IPv4 10.10.3.10 > 10.10.3.20 ttl 64
            TCP 40404 > 34455 flags 0x10 seq 2526681216 payload 0
 9  type 3  02:42:0a:0a:03:0a > 02:42:0a:0a:03:14
            IPv4 10.10.3.10 > 10.10.3.20 ttl 64
            TCP 40404 > 34455 flags 0x10 seq 2526681216 payload 0
10  type 3  02:42:0a:0a:03:14 > 02:42:0a:0a:03:0a
            IPv4 10.10.3.20 > 10.10.3.10 ttl 64
            TCP 34455 > 40404 flags 0x11 seq 3758994494 payload 0
11  type 3  02:42:0a:0a:03:0a > 02:42:0a:0a:03:14
            IPv4 10.10.3.10 > 10.10.3.20 ttl 64
            TCP 40404 > 34455 flags 0x10 seq 2526681216 payload 0
12  type 3  02:42:0a:0a:03:0a > 02:42:0a:0a:03:14
            IPv4 10.10.3.10 > 10.10.3.20 ttl 64
            TCP 40404 > 34455 flags 0x11 seq 2526681216 payload 0
13  type 3  02:42:0a:0a:03:14 > 02:42:0a:0a:03:0a
            IPv4 10.10.3.20 > 10.10.3.10 ttl 64
            TCP 34455 > 40404 flags 0x10 seq 3758994495 payload 0
^Cyasser@codespaces-46120a:~/cyberlabs/Module1-Network-Attacks-and-Defense/Session5$ 
```

![ex4-step3](screenshots/ex4-step3.png)

```text
$ sudo python3 sniffer.py -i lab0 -c 1 -f 'tcp prot 40404'
tcpdump: can't parse filter expression: syntax error
Traceback (most recent call last):
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session5/sniffer.py", line 59, in <module>
    attach_filter(sniffer_socket, compile_filter(args.expression))
                                  ~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session5/sniffer.py", line 24, in compile_filter
    output = subprocess.check_output(command, text=True)
  File "/home/codespace/.python/current/lib/python3.14/subprocess.py", line 472, in check_output
    return run(*popenargs, stdout=PIPE, timeout=timeout, check=True,
           ~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
               **kwargs).stdout
               ^^^^^^^^^
  File "/home/codespace/.python/current/lib/python3.14/subprocess.py", line 577, in run
    raise CalledProcessError(retcode, process.args,
                             output=stdout, stderr=stderr)
subprocess.CalledProcessError: Command '['tcpdump', '-y', 'EN10MB', '-ddd', 'tcp prot 40404']' returned non-zero exit status 1.
```

1. The compiled program for `ip`.
   - **1a.** **4** instructions.
   - **1b.** `{ 0x15, 0, 1, 0x00000800 }`
   - **1c.** **262144**.
2. `ip_only.py` beside the unfiltered sniffer.
   - **2a.** **4** frames.
   - **2b.** **`0x0806`** (ARP): the flushed table made this machine ask for the target's MAC first.
3. The sniffer with `-f 'tcp port 40404'`.
   - **3a.** **13** frames.
   - **3b.** `tcpdump: can't parse filter expression: syntax error`
4. Short answers.
   - **Q1.** In the kernel, by the socket filter, before any copy to the program: a rejected frame is never copied to user space, never wakes the program and is never parsed in Python.
   - **Q2.** A socket opened with `ETH_P_ALL` starts queueing every frame at once, so frames that arrive before the filter is attached would sit in its queue unfiltered. Protocol 0 receives nothing; the filter is attached first, and `bind` with `ETH_P_ALL` then turns reception on with the filter already in place.

---

## Exercise 5: Write a pcap File and Check It Against tcpdump

**Step 2: tcpdump (left), the sniffer (middle), the transfer (right):**

```text
yasser@codespaces-46120a:~/cyberlabs/Module1-Network-Attacks-and-Defense/Sessio
$ sudo tcpdump -i lab0 -n -w tcpdump.pcap 'tcp port 40404'
libibverbs: Warning: couldn't open config directory '/etc/libibverbs.d'.
tcpdump: listening on lab0, link-type EN10MB (Ethernet), snapshot length 262144 bytes
^C13 packets captured
13 packets received by filter
0 packets dropped by kernel
```

```text
yasser@codespaces-46120a:~/cyberlabs/Module1-Network-Attack
$ sudo python3 sniffer.py -i lab0 --promisc -f 'tcp port 40404' -w transfer.pcap
^C13 frames written to transfer.pcap
```

![ex5-step2](screenshots/ex5-step2.png)

**Step 3:**

```text
$ ls -l tcpdump.pcap transfer.pcap
-rw-r--r-- 1 tcpdump tcpdump 4149 Nov 26 00:30 tcpdump.pcap
-rw-r--r-- 1 root    root    4149 Nov 26 00:30 transfer.pcap
$ diff <(tcpdump -n -t -x -r tcpdump.pcap) <(tcpdump -n -t -x -r transfer.pcap) && echo same frames
reading from file transfer.pcapreading from file tcpdump.pcap, link-type EN10MB (Ethernet), snapshot length 262144
, link-type EN10MB (Ethernet), snapshot length 65535
same frames
$ tcpdump -n -r transfer.pcap
reading from file transfer.pcap, link-type EN10MB (Ethernet), snapshot length 65535
00:29:55.222190 IP 10.10.3.20.36081 > 10.10.3.10.40404: Flags [S], seq 3835515275, win 64240, options [mss 1460,sackOK,TS val 647180759 ecr 0,nop,wscale 7], length 0
00:29:55.222283 IP 10.10.3.10.40404 > 10.10.3.20.36081: Flags [S.], seq 1287531950, ack 3835515276, win 65160, options [mss 1460,sackOK,TS val 3189699475 ecr 647180759,nop,wscale 7], length 0
00:29:55.222296 IP 10.10.3.20.36081 > 10.10.3.10.40404: Flags [.], ack 1, win 502, options [nop,nop,TS val 647180759 ecr 3189699475], length 0
00:29:55.222303 IP 10.10.3.20.36081 > 10.10.3.10.40404: Flags [.], seq 1:1449, ack 1, win 502, options [nop,nop,TS val 647180759 ecr 3189699475], length 1448
00:29:55.222316 IP 10.10.3.20.36081 > 10.10.3.10.40404: Flags [.], seq 1449:2897, ack 1, win 502, options [nop,nop,TS val 647180759 ecr 3189699475], length 1448
00:29:55.222323 IP 10.10.3.20.36081 > 10.10.3.10.40404: Flags [P.], seq 2897:3044, ack 1, win 502, options [nop,nop,TS val 647180759 ecr 3189699475], length 147
00:29:55.222329 IP 10.10.3.10.40404 > 10.10.3.20.36081: Flags [.], ack 1449, win 532, options [nop,nop,TS val 3189699475 ecr 647180759], length 0
00:29:55.222333 IP 10.10.3.10.40404 > 10.10.3.20.36081: Flags [.], ack 2897, win 555, options [nop,nop,TS val 3189699475 ecr 647180759], length 0
00:29:55.222337 IP 10.10.3.10.40404 > 10.10.3.20.36081: Flags [.], ack 3044, win 577, options [nop,nop,TS val 3189699475 ecr 647180759], length 0
00:29:55.222341 IP 10.10.3.20.36081 > 10.10.3.10.40404: Flags [F.], seq 3044, ack 1, win 502, options [nop,nop,TS val 647180760 ecr 3189699475], length 0
00:29:55.263365 IP 10.10.3.10.40404 > 10.10.3.20.36081: Flags [.], ack 3045, win 577, options [nop,nop,TS val 3189699517 ecr 647180760], length 0
00:29:58.604067 IP 10.10.3.10.40404 > 10.10.3.20.36081: Flags [F.], seq 1, ack 3045, win 577, options [nop,nop,TS val 3189702857 ecr 647180760], length 0
00:29:58.604101 IP 10.10.3.20.36081 > 10.10.3.10.40404: Flags [.], ack 2, win 502, options [nop,nop,TS val 647184141 ecr 3189702857], length 0
$ capinfos transfer.pcap
File name:           transfer.pcap
File type:           Wireshark/tcpdump/... - pcap
File encapsulation:  Ethernet
File timestamp precision:  microseconds (6)
Packet size limit:   file hdr: 65535 bytes
Number of packets:   13
File size:           4149 bytes
Data size:           3917 bytes
Capture duration:    3.381911 seconds
First packet time:   2026-11-26 00:29:55.222190
Last packet time:    2026-11-26 00:29:58.604101
Data byte rate:      1158 bytes/s
Data bit rate:       9265 bits/s
Average packet size: 301.31 bytes
Average packet rate: 3 packets/s
SHA256:              f08431b430c2d5e8d33fef21e23c8d548dfc2752de5e62f4d2891ab9c7972457
SHA1:                12711a829975ea721594c80c94a62890ac1a6217
Strict time order:   True
Number of interfaces in file: 1
Interface #0 info:
                     Encapsulation = Ethernet (1 - ether)
                     Capture length = 65535
                     Time precision = microseconds (6)
                     Time ticks per second = 1000000
                     Number of stat entries = 0
                     Number of packets = 13
$ xxd -g 1 -l 24 transfer.pcap
00000000: d4 c3 b2 a1 02 00 04 00 00 00 00 00 00 00 00 00  ................
00000010: ff ff 00 00 01 00 00 00                          ........
$ xxd -g 1 -l 24 tcpdump.pcap
00000000: d4 c3 b2 a1 02 00 04 00 00 00 00 00 00 00 00 00  ................
00000010: 00 00 04 00 01 00 00 00                          ........
```

**Step 4: `transfer.pcap` in Wireshark, frame 4 selected and its Frame section expanded:**

![ex5-wireshark](screenshots/ex5-wireshark.png)

```text
$ tshark -n -r transfer.pcap -Y 'frame.number == 4' -T fields -e frame.len -e frame.cap_len
1514    1514
```

1. The two captures.
   - **1a.** The sniffer wrote **13** frames; tcpdump captured **13** packets.
   - **1b.** **4149** bytes each.
   - **1c.** `tcpdump.pcap` belongs to **`tcpdump`** (tcpdump drops root before writing); `transfer.pcap` to **`root`** (the sniffer ran under `sudo` throughout).
2. The check.
   - **2a.** Only the two `reading from file` lines (on stderr) and `same frames`: the frames are identical, byte for byte and in order.
3. The file headers.
   - **3a.** `d4 c3 b2 a1`.
   - **3b.** The **snapshot length**: `transfer.pcap` holds **65535** (`ff ff 00 00`), `tcpdump.pcap` **262144** (`00 00 04 00`).
4. Wireshark.
   - **4a.** Frame Length **1514** bytes, Capture Length **1514** bytes.
5. Short answers.
   - **Q1.** `'='` packs in the machine's own order, and this machine is little-endian, so `0xa1b2c3d4` is stored low byte first, `d4 c3 b2 a1`. A reader on a big-endian machine reads `0xd4c3b2a1`, recognises it as the swapped magic number, and swaps every field it reads from the file.
   - **Q2.** They differ when a frame is longer than the snapshot length: tcpdump then stores only the first *snaplen* bytes and records the original length separately. The sniffer stores exactly what `recvfrom(65535)` returned and never learns whether the frame was longer, so it writes `len(frame)` twice.

---

## Exercise 6: Group the Capture Into Flows

```python
# @starter flows.py
import ipaddress
import struct

PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 58: "ICMPv6"}


def flow_key(frame):
    if len(frame) < 14:
        return None, None
    ethertype = struct.unpack_from("!H", frame, 12)[0]
    if ethertype == 0x0800 and len(frame) >= 34:
        protocol, source, destination = frame[23], frame[26:30], frame[30:34]
        transport = 14 + (frame[14] & 0x0F) * 4
    elif ethertype == 0x86DD and len(frame) >= 54:
        protocol, source, destination = frame[20], frame[22:38], frame[38:54]
        transport = 54
    else:
        return None, None
    source_port = destination_port = 0
    if protocol in (6, 17) and len(frame) >= transport + 4:
        source_port, destination_port = struct.unpack_from("!HH", frame, transport)
    a = (ipaddress.ip_address(source), source_port)
    b = (ipaddress.ip_address(destination), destination_port)
    if a <= b:
        return (protocol, a, b), 0
    return (protocol, b, a), 1


def add_to_flows(flows, frame, now):
    key, direction = flow_key(frame)
    if key is None:
        return False
    new_record = {"packets": [0, 0], "bytes": 0, "first": now, "last": now}
    record = flows.setdefault(key, new_record)
    record["packets"][direction] += 1
    record["bytes"] += len(frame)
    record["last"] = now
    return True


def endpoint_text(protocol, endpoint):
    address, port = endpoint
    if protocol not in (6, 17):
        return str(address)
    if address.version == 6:
        return f"[{address}]:{port}"
    return f"{address}:{port}"


def print_flows(flows, frames_skipped):
    print(f"{'protocol':8}  {'endpoint A':21}  {'endpoint B':21}  {'A>B':>4}  {'B>A':>4}  {'bytes':>6}  {'seconds':>7}")
    by_size = sorted(flows.items(), key=lambda item: item[1]["bytes"], reverse=True)
    for (protocol, a, b), record in by_size:
        name = PROTOCOL_NAMES.get(protocol, str(protocol))
        forward, backward = record["packets"]
        print(f"{name:8}  {endpoint_text(protocol, a):21}  {endpoint_text(protocol, b):21}  {forward:4}  {backward:4}"
              f"  {record['bytes']:6}  {record['last'] - record['first']:7.3f}")
    print(f"{frames_skipped} frames not in a flow (not IPv4 or IPv6)")
```

**Step 3: the help, then the flow table (left) for one transfer plus both pings (right):**

```text
$ python3 sniffer.py -h
usage: sniffer.py [-h] -i INTERFACE [-c COUNT] [--promisc] [-f EXPRESSION] [-w FILE] [--flows]

Print every frame that crosses one interface.

options:
  -h, --help     show this help message and exit
  -i INTERFACE   interface to capture on
  -c COUNT       stop after COUNT frames
  --promisc      also receive frames for other hosts
  -f EXPRESSION  keep only frames that match EXPRESSION
  -w FILE        write the frames to FILE in pcap format
  --flows        print a table of flows at the end
```

```text
$ sudo python3 sniffer.py -i lab0 --promisc --flows -w lab.pcap
^C29 frames written to lab.pcap
protocol  endpoint A             endpoint B              A>B   B>A   bytes  seconds
TCP       10.10.3.10:40404       10.10.3.20:37343          6     7    3917    3.384
ICMP      10.10.3.1              10.10.3.10                3     3     588    2.080
ICMP      10.10.3.10             10.10.3.20                3     3     588    2.000
4 frames not in a flow (not IPv4 or IPv6)
```

![ex6-step3](screenshots/ex6-step3.png)

**Step 4: tshark's conversations:**

```text
$ tshark -n -r lab.pcap -q -z conv,tcp
================================================================================
TCP Conversations
Filter:<No Filter>
                                                           |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                                           | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.10.3.20:37343           <-> 10.10.3.10:40404                 6 404 bytes       7 3513 bytes      13 3917 bytes     0.900661000         3.3840
================================================================================
$ tshark -n -r lab.pcap -q -z conv,ip
================================================================================
IPv4 Conversations
Filter:<No Filter>
                                               |       <-      | |       ->      | |     Total     |    Relative    |   Duration   |
                                               | Frames  Bytes | | Frames  Bytes | | Frames  Bytes |      Start     |              |
10.10.3.20           <-> 10.10.3.10                 9 698 bytes      10 3807 bytes      19 4505 bytes     0.161101000         4.1236
10.10.3.1            <-> 10.10.3.10                 3 294 bytes       3 294 bytes       6 588 bytes     0.000000000         2.0801
================================================================================
```

1. Your table.
   - **1a.** **3** rows.
   - **1b.** A>B **6**, B>A **7**; **3917** bytes in all.
   - **1c.** **4** frames (the ARP lookups).
2. tshark's TCP conversation.
   - **2a.** **13** frames, **3917** bytes.
   - **2b.** **`10.10.3.20:37343`**, the client, which opened the connection; my key lists the lower endpoint first, `10.10.3.10:40404`.
3. tshark's IPv4 conversations.
   - **3a.** **19** frames.
4. Short answers.
   - **Q1.** The TCP row (13 frames) plus the ICMP row for `10.10.3.10`–`10.10.3.20` (6 frames, the sender's pings): 19. My key includes the protocol and the ports (0 for ICMP), so the same host pair makes two rows; tshark's IPv4 view keys on addresses only.
   - **Q2.** Every column would stay the same: protocol, endpoints and ports, packet counts per direction, bytes and duration all come from headers that encryption leaves in the clear. Anyone who captures the traffic still learns who talked to whom, on which service, when, for how long and roughly how much was sent.

---

## Exercise 7: Rebuild the File and Prove It by Its Hash

**`rebuild.py` as Exercise 7 completes it:**

```python
#!/usr/bin/env python3
# @starter rebuild.py
import argparse
import struct
import sys

from flows import flow_key

SYN, ACK, FIN = 0x02, 0x10, 0x01


def read_records(path):
    data = open(path, "rb").read()
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic not in (0xA1B2C3D4, 0xD4C3B2A1):
        sys.exit(f"{path}: not a pcap file")
    order = "<" if magic == 0xA1B2C3D4 else ">"
    offset = 24
    while offset + 16 <= len(data):
        _, _, captured, _ = struct.unpack_from(order + "IIII", data, offset)
        yield data[offset + 16: offset + 16 + captured]
        offset += 16 + captured


def tcp_segment(frame):
    ethertype = frame[12:14]
    if ethertype == b"\x08\x00" and len(frame) >= 34 and frame[23] == 6:
        tcp = 14 + (frame[14] & 0x0F) * 4
        packet_end = 14 + struct.unpack_from("!H", frame, 16)[0]
    elif ethertype == b"\x86\xdd" and len(frame) >= 54 and frame[20] == 6:
        tcp = 54
        packet_end = 54 + struct.unpack_from("!H", frame, 18)[0]
    else:
        return None
    if len(frame) < tcp + 20:
        return None
    sequence = struct.unpack_from("!L", frame, tcp + 4)[0]
    payload_start = tcp + (frame[tcp + 12] >> 4) * 4
    return sequence, frame[tcp + 13], frame[payload_start:packet_end]


parser = argparse.ArgumentParser(description="Rebuild the data one TCP connection sent.")
parser.add_argument("-r", dest="file", required=True, help="pcap file to read")
parser.add_argument("-w", dest="output", required=True, help="write the data to OUTPUT")
args = parser.parse_args()

segments, repeated = {}, 0
connection = first_byte = end = None
for frame in read_records(args.file):
    segment = tcp_segment(frame)
    if segment is None:
        continue
    sequence, flags, payload = segment
    if connection is None and flags & (SYN | ACK) == SYN:
        connection = flow_key(frame)
        first_byte = (sequence + 1) % 2**32
        continue
    if connection is None or flow_key(frame) != connection:
        continue
    offset = (sequence - first_byte) % 2**32
    if payload:
        repeated += offset in segments
        segments[offset] = payload
    if flags & FIN:
        end = offset + len(payload)

data = b""
for offset in sorted(segments):
    if offset > len(data):
        sys.exit(f"missing bytes {len(data)} to {offset - 1}: no file written")
    data += segments[offset][len(data) - offset:]
if end is None:
    sys.exit("no FIN in the capture, so the end is unknown: no file written")
if len(data) < end:
    sys.exit(f"missing bytes {len(data)} to {end - 1}: no file written")
open(args.output, "wb").write(data)
print(f"{len(data)} bytes written to {args.output}: "
      f"{len(segments)} segments, {repeated} repeated")
```

```text
$ python3 rebuild.py -h
usage: rebuild.py [-h] -r FILE -w OUTPUT

Rebuild the data one TCP connection sent.

options:
  -h, --help  show this help message and exit
  -r FILE     pcap file to read
  -w OUTPUT   write the data to OUTPUT
$ python3 rebuild.py -r transfer.pcap -w rebuilt.conf
3043 bytes written to rebuilt.conf: 3 segments, 0 repeated
$ sha256sum inventory.conf rebuilt.conf
25475a82a35fdd78bbfbbed72faa5e95a5408a206dd1b7d4c3684f24debb2039  inventory.conf
25475a82a35fdd78bbfbbed72faa5e95a5408a206dd1b7d4c3684f24debb2039  rebuilt.conf
$ grep -n password rebuilt.conf
15:password = LabOnly-Inventory-2026
```

```text
$ tshark -r transfer.pcap -q -z follow,tcp,raw,0 | grep '^[0-9a-f]' | xxd -r -p | sha256sum
25475a82a35fdd78bbfbbed72faa5e95a5408a206dd1b7d4c3684f24debb2039  -
$ python3 rebuild.py -r inventory.conf -w x.conf
inventory.conf: not a pcap file
```

![ex7-step3](screenshots/ex7-step3.png)

1. The rebuild.
   - **1a.** **3** segments, **0** repeated.
   - **1b.** **Yes**, both `25475a82…039`.
   - **1c.** Line **15**: `password = LabOnly-Inventory-2026`.
2. tshark's stream.
   - **2a.** **Yes**, the same hash.
3. The file that is not a capture.
   - **3a.** `inventory.conf: not a pcap file`
4. Short answers.
   - **Q1.** A capture can hold segments out of order, and repeats; the sequence number gives each payload's real position, so placing by offset rebuilds the stream in the order it was sent, holds a retransmission once, and exposes any gap.
   - **Q2.** Neither end was this machine, yet from one passive capture it rebuilt the file byte for byte, password included. Any file sent in cleartext across a network someone can capture is readable by that someone; only encryption prevents it.

---

## Choice Exercises (8 and 10 done; at least one required)

### Exercise 8: The Process Behind a Packet Socket

**Before starting anything:**

```text
$ sudo ss -0 -p
Netid                       Recv-Q                       Send-Q                                             Local Address:Port                                             Peer Address:Port                      Process                       
p_raw                       0                            0                                                           LLDP:eth0                                                         *                                                        
$ cat /proc/net/packet
sk               RefCnt Type Proto  Iface R Rmem   User   Inode
0000000000000000 3      3    88cc   2     1 0      100    5716  
$ ip -d link show lab0 | grep -o 'promiscuity [0-9]*'
promiscuity 0
```

![ex8-before](screenshots/ex8-before.png)

**The sniffer without `--promisc`:**

```text
$ sudo ss -0 -p
Netid        Recv-Q        Send-Q               Local Address:Port               Peer Address:Port       Process       
p_raw        0             0                             LLDP:eth0                           *                         
p_raw        0             0                                *:lab0                           *            users:(("python3",pid=97241,fd=3))
$ cat /proc/net/packet
sk               RefCnt Type Proto  Iface R Rmem   User   Inode
0000000000000000 3      3    88cc   2     1 0      100    5716  
0000000000000000 3      3    0003   30    1 0      0      533868
$ ip -d link show lab0 | grep -o 'promiscuity [0-9]*'
promiscuity 0
```

![ex8-nopromisc](screenshots/ex8-nopromisc.png)

**The sniffer with `--promisc` and tcpdump together:**

```text
$ sudo ss -0 -p
Netid    Recv-Q    Send-Q       Local Address:Port         Peer Address:Port    Process                                                                         
p_raw    0         0                     LLDP:eth0                     *                                                                                        
p_raw    0         0                        *:lab0                     *         users:(("tcpdump",pid=97873,fd=4))                                             
p_raw    0         0                        *:lab0                     *         users:(("python3",pid=97869,fd=3))                                             
$ ip -d link show lab0 | grep -o 'promiscuity [0-9]*'
promiscuity 2
```

![ex8-both](screenshots/ex8-both.png)

- **1a.** One packet socket already exists: a `SOCK_RAW` socket for protocol `0x88cc` (LLDP) on `eth0`, owned by user 100. `ss` names no process for it even with `sudo`: the program belongs to the codespace platform, outside what this machine's `/proc` shows.
- **2a.** `Netid` **`p_raw`**, local address **`*:lab0`**, with `users:(("python3",…))`.
- **2b.** `promiscuity 0`.
- **3a.** `promiscuity 2`: one request from the sniffer, one from tcpdump.
- **Q1.** The counter shows only sockets that asked for promiscuous mode; a sniffer that never asks reads every frame addressed to this host and stays invisible to it. The socket list shows every packet socket, its interface and its process. A check run on the machine itself can still miss a sniffer on another host, one in a network namespace or container it cannot see (like the LLDP socket above), or one hidden by a compromised kernel or tools.

### Exercise 10: IPv6 Frames Built by Hand

```python
"""make_v6_pcap.py: write v6.pcap, an IPv6/TCP capture built by hand, out of order and wrapping"""
import ipaddress
import struct

CLIENT, SERVER = ipaddress.ip_address("fd00::14"), ipaddress.ip_address("fd00::a")
CLIENT_PORT, SERVER_PORT = 40000, 7777
CLIENT_MAC = bytes.fromhex("02420a0a0314")
SERVER_MAC = bytes.fromhex("02420a0a030a")
SYN_SEQ = 4294967290
SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01


def frame(sequence, flags, payload=b""):
    tcp = struct.pack("!HHLLBBHHH", CLIENT_PORT, SERVER_PORT, sequence % 2**32, 0,
                      5 << 4, flags, 0xFFFF, 0, 0)
    ipv6 = struct.pack("!IHBB16s16s", 6 << 28, len(tcp) + len(payload), 6, 64,
                       CLIENT.packed, SERVER.packed)
    ethernet = struct.pack("!6s6sH", SERVER_MAC, CLIENT_MAC, 0x86DD)
    return ethernet + ipv6 + tcp + payload


first = SYN_SEQ + 1                     # the SYN counts as one
frames = [
    frame(SYN_SEQ, SYN),
    frame(first + 6, ACK | PSH, b"world\n"),     # second segment first
    frame(first, ACK | PSH, b"hello "),
    frame(first + 12, ACK | FIN),
]

with open("v6.pcap", "wb") as out:
    out.write(struct.pack("=IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for number, data in enumerate(frames):
        out.write(struct.pack("=IIII", 1762905600, number * 1000, len(data), len(data)) + data)
print(f"wrote v6.pcap: {len(frames)} frames, "
      f"sequence numbers {[(SYN_SEQ + n) % 2**32 for n in (0, 7, 1, 13)]}")
```

```text
$ python3 make_v6_pcap.py
wrote v6.pcap: 4 frames, sequence numbers [4294967290, 1, 4294967291, 7]
$ tshark -n -r v6.pcap -T fields -e frame.number -e ipv6.src -e ipv6.dst -e tcp.seq_raw -e tcp.len -e tcp.flags.str
1       fd00::14        fd00::a 4294967290      0       ··········S·
2       fd00::14        fd00::a 1       6       ·······AP···
3       fd00::14        fd00::a 4294967291      6       ·······AP···
4       fd00::14        fd00::a 7       0       ·······A···F
$ python3 rebuild.py -r v6.pcap -w v6.txt
12 bytes written to v6.txt: 2 segments, 0 repeated
$ xxd v6.txt
00000000: 6865 6c6c 6f20 776f 726c 640a            hello world.
```

![ex10](screenshots/ex10.png)

- **1a.** Raw sequence number **1** for `world\n` (frame 2).
- **2a.** **12** bytes, **2** segments.
- **Q1.** `offset = (sequence - first_byte) % 2**32`: the first data byte is 4294967291, so `world\n` is at (1 − 4294967291) mod 2³² = **6**. Without the modulo the offset would be **−4294967290**.

---

## CTF Challenge 1: Rebuild Every Transfer and Find the One That Matches

**`ctf_service.py`** is the guide's sender, saved as given.

**The capture needs `--promisc`:** this machine is not an end of any of the six connections.

```text
$ sudo python3 sniffer.py -i lab0 --promisc -f 'tcp port 40404' -w ctf.pcap
^C63 frames written to ctf.pcap
```

```python
"""solve1.py: rebuild every TCP connection in a capture and find the file whose hash matches"""
import hashlib
import re
import struct
import sys

from flows import flow_key


def read_records(path):
    data = open(path, "rb").read()
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic not in (0xA1B2C3D4, 0xD4C3B2A1):
        sys.exit(f"{path}: not a pcap file")
    order = "<" if magic == 0xA1B2C3D4 else ">"
    offset = 24
    while offset + 16 <= len(data):
        _, _, captured, _ = struct.unpack_from(order + "IIII", data, offset)
        yield data[offset + 16: offset + 16 + captured]
        offset += 16 + captured


def tcp_segment(frame):
    ethertype = frame[12:14]
    if ethertype == b"\x08\x00" and len(frame) >= 34 and frame[23] == 6:
        tcp = 14 + (frame[14] & 0x0F) * 4
        packet_end = 14 + struct.unpack_from("!H", frame, 16)[0]
    elif ethertype == b"\x86\xdd" and len(frame) >= 54 and frame[20] == 6:
        tcp = 54
        packet_end = 54 + struct.unpack_from("!H", frame, 18)[0]
    else:
        return None
    if len(frame) < tcp + 20:
        return None
    sequence = struct.unpack_from("!L", frame, tcp + 4)[0]
    payload_start = tcp + (frame[tcp + 12] >> 4) * 4
    return sequence, frame[tcp + 13], frame[payload_start:packet_end]


WANTED = "0a343181dfb5d4c30a3d6dbacfeec1780764cb6e5834ba16ced8cdd88390574d"
SYN, ACK = 0x02, 0x10

if len(sys.argv) != 2:
    sys.exit("usage: python3 solve1.py CAPTURE_FILE")

# One record per connection: the opener's direction, its first data byte, its segments by offset.
connections = {}
for frame in read_records(sys.argv[1]):
    segment = tcp_segment(frame)
    if segment is None:
        continue
    sequence, flags, payload = segment
    key, direction = flow_key(frame)
    if flags & (SYN | ACK) == SYN:
        connections[key] = {"opener": direction, "first": (sequence + 1) % 2**32, "segments": {}}
        continue
    record = connections.get(key)
    if record is None or direction != record["opener"] or not payload:
        continue
    record["segments"][(sequence - record["first"]) % 2**32] = payload

match = None
for number, (key, record) in enumerate(connections.items(), 1):
    _, a, b = key
    client, server = (a, b) if record["opener"] == 0 else (b, a)
    data = b""
    for offset in sorted(record["segments"]):
        if offset > len(data):
            break
        data += record["segments"][offset][len(data) - offset:]
    digest = hashlib.sha256(data).hexdigest()
    print(f"connection {number}: {client[0]}:{client[1]} > {server[0]}:{server[1]}  "
          f"{len(data)} bytes  sha256 {digest}")
    if digest == WANTED:
        match = data

if match is None:
    sys.exit("no connection's file matches the hash")
token = re.search(rb"recovery_token = (\S+)", match).group(1).decode()
print("matching file found; its token:", token)
```

**The sender, then the solver:**

```text
$ python3 ctf_service.py
listening: 10.10.3.10:40404
sending 6 files at once
sent
$ python3 solve1.py ctf.pcap
connection 1: 10.10.3.20:44311 > 10.10.3.10:40404  2422 bytes  sha256 bb0664cbb5fcdb02ff93ac5e12d55e96bc5833d846261a893acc1f4dc3bd4901
connection 2: 10.10.3.20:36389 > 10.10.3.10:40404  2482 bytes  sha256 bf45130d3d761eb640babf8380081edf2bcd7038c78f5d028ce09bc7ac0655ba
connection 3: 10.10.3.20:44519 > 10.10.3.10:40404  3110 bytes  sha256 c32c63de435f0b7364f8a791a598017251e7dc4172e9a0a59517693d3f2332b3
connection 4: 10.10.3.20:36307 > 10.10.3.10:40404  2514 bytes  sha256 8fdec81ac1067791f027444783323b08ddda156f65e20cc3e6611181c4a9d08a
connection 5: 10.10.3.20:44419 > 10.10.3.10:40404  2610 bytes  sha256 a6c3d0bef4608ff20fadbacbd49a14410099ed8c12951c92f6c61a17db68a7d7
connection 6: 10.10.3.20:34513 > 10.10.3.10:40404  2866 bytes  sha256 0a343181dfb5d4c30a3d6dbacfeec1780764cb6e5834ba16ced8cdd88390574d
matching file found; its token: FLAG{r3bu1lt_byt3_f0r_byt3}
```

![ctf](screenshots/ctf.png)

**Flag:** `FLAG{r3bu1lt_byt3_f0r_byt3}`

**Approach:** capture in promiscuous mode with a kernel filter for port 40404, then read the pcap with `struct`, keep one record per flow key (opener's direction, first data byte, segments by offset), rebuild every connection from the side that opened it, and print the token from the one file whose SHA-256 equals the brief's (connection 6 here, found by hash, not by position).

---

## Anything that failed

- Nothing failed in the final runs. This machine keeps no kernel journal, so `journalctl -k` found no files; the same kernel log was read with `dmesg`.
- The first attempt at the Wireshark screenshot could not start Wireshark (a log-file permission problem in the scripted setup); it was taken again, and the screenshot above is from that retake.

## AI Assistance

- **Tool:** Claude (Anthropic), via Claude Code.
- **What it did:** set up the lab environment, assisted through code implementations, and drafted the answers.
- **What I did myself:** prompting, implementation, running the code, and taking screenshots from outputs.
