# Module 1 · Session 5 — Home Task Submission

## Building a Packet Sniffer and Traffic Analysis

**Name:** Yasser Mohamed Ismail

**Date:** 26 November 2026

> **Run environment.** Every run below was made as the user `yasser` in a GitHub Codespace (Ubuntu 24.04, Python 3.14, Docker 29) standing in for the Kali VM, in `~/cyberlabs/Module1-Network-Attacks-and-Defense/Session5`, with the Practical Guide's lab (bridge `lab0`, target `10.10.3.10`, sender `10.10.3.20`) and its `sniffer.py`, `flows.py` and `rebuild.py`. `make_uploads.py` is the guide's, saved as given. Prompts are shortened to `$`. See **AI Assistance** at the end.

---

# Pair 1: Capture Files and Capture Sockets

## Task 1: Recover a Credential From a Saved Capture

**`rebuild.py` with Task 1's lines** (the `-p` option; the two TODOs fill `client` and the skip):

```python
#!/usr/bin/env python3
# @starter rebuild.py
# Exercise 7's rebuild, with the Home Task's -p option (Task 1) added: without -p it
# behaves exactly as Exercise 7 asks, rebuilding the first connection the capture opens.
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
parser.add_argument("-p", dest="client_port", type=int, help="rebuild the connection opened from client port PORT")
args = parser.parse_args()

segments, repeated = {}, 0
connection = first_byte = end = None
for frame in read_records(args.file):
    segment = tcp_segment(frame)
    if segment is None:
        continue
    sequence, flags, payload = segment
    if connection is None and flags & (SYN | ACK) == SYN:
        key, direction = flow_key(frame)
        client = key[1] if direction == 0 else key[2]
        if args.client_port is not None and client[1] != args.client_port:
            continue
        connection = (key, direction)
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

if connection is None:
    sys.exit("no connection opened in the capture from that client port: no file written")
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
usage: rebuild.py [-h] -r FILE -w OUTPUT [-p CLIENT_PORT]

Rebuild the data one TCP connection sent.

options:
  -h, --help      show this help message and exit
  -r FILE         pcap file to read
  -w OUTPUT       write the data to OUTPUT
  -p CLIENT_PORT  rebuild the connection opened from client port PORT
```

**Step 2: the capture with its flow table (left) while the uploads run (right):**

```text
$ sudo python3 sniffer.py -i lab0 --promisc -f 'tcp port 40404' --flows -w uploads.pcap
^C50 frames written to uploads.pcap
protocol  endpoint A             endpoint B              A>B   B>A   bytes  seconds
TCP       10.10.3.10:40404       10.10.3.20:36871          6     8    4050    0.003
TCP       10.10.3.10:40404       10.10.3.20:35893          5     7    3393    0.005
TCP       10.10.3.10:40404       10.10.3.20:44937          5     7    2830    0.004
TCP       10.10.3.10:40404       10.10.3.20:35033          5     7    2406    0.005
0 frames not in a flow (not IPv4 or IPv6)
```

```text
$ python3 make_uploads.py
listening: 10.10.3.10:40404
uploading 4 backups in cleartext, one after another
done
```

![ht1-step2](screenshots/ht1-step2.png)

**Step 3: every rebuild, the `grep`, and a port no connection used:**

```text
$ python3 rebuild.py -r uploads.pcap -w first.bin
1507 bytes written to first.bin: 2 segments, 0 repeated
$ python3 rebuild.py -r uploads.pcap -p 35033 -w upload_35033.bin
1507 bytes written to upload_35033.bin: 2 segments, 0 repeated
$ python3 rebuild.py -r uploads.pcap -p 44937 -w upload_44937.bin
1931 bytes written to upload_44937.bin: 2 segments, 0 repeated
$ python3 rebuild.py -r uploads.pcap -p 35893 -w upload_35893.bin
2494 bytes written to upload_35893.bin: 2 segments, 0 repeated
$ python3 rebuild.py -r uploads.pcap -p 36871 -w upload_36871.bin
3019 bytes written to upload_36871.bin: 3 segments, 0 repeated
$ grep -n -E 'password|api_key' first.bin upload_*.bin
first.bin:22:password = LabOnly-Payroll-Ledger-2026
upload_35033.bin:22:password = LabOnly-Payroll-Ledger-2026
upload_35893.bin:22:api_key = LabOnly-Monitoring-Token-2026
upload_36871.bin:20:password = LabOnly-Fileshare-Sync-2026
upload_44937.bin:20:password = LabOnly-Helpdesk-Tickets-2026
$ python3 rebuild.py -r uploads.pcap -p 1 -w none.bin
no connection opened in the capture from that client port: no file written
$ echo $?
1
```

![ht1-step3](screenshots/ht1-step3.png)

1. The rebuild with no `-p`.
   - **1a.** **1507** bytes in **2** segments: the first connection the capture opened (client port 35033, the payroll backup).
2. The four rebuilds by client port.
   - **1b.** **3** segments for the largest upload (3019 bytes, port 36871).
   - **1c.** `api_key = LabOnly-Monitoring-Token-2026`
   - **1d.** A capture file is the traffic itself, kept: it holds every byte that crossed, and rebuilding a cleartext upload from it needs no network access, no privilege and no time limit. Whoever reads the file later, from a backup, a shared drive or a stolen laptop, gets every credential in it. Capture files must be treated as being as sensitive as the secrets they hold: kept only where needed, access-controlled, encrypted at rest, deleted when done, and never committed to a repository.

## Task 2: List Every Packet Socket and Its Process

```python
"""find_sniffers.py: list every packet socket on this machine, its interface and the process that holds it"""
import os
import socket

TYPES = {3: "SOCK_RAW", 2: "SOCK_DGRAM"}
PROTOCOLS = {0x0003: "ETH_P_ALL", 0x0806: "ARP", 0x0800: "IP", 0x86DD: "IPv6", 0x0000: "none"}


def packet_sockets():
    """(inode, type, protocol, interface index) for each line of /proc/net/packet."""
    sockets = []
    with open("/proc/net/packet") as table:
        next(table)                                   # sk RefCnt Type Proto Iface R Rmem User Inode
        for line in table:
            fields = line.split()
            if len(fields) < 9:
                continue
            sockets.append((int(fields[8]), int(fields[2]), int(fields[3], 16), int(fields[4])))
    return sockets


def socket_owners():
    """Map each socket inode to the processes that hold it, read from /proc/<pid>/fd."""
    owners = {}
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            name = open(f"/proc/{pid}/comm").read().strip()
            for fd in os.listdir(f"/proc/{pid}/fd"):
                target = os.readlink(f"/proc/{pid}/fd/{fd}")
                if target.startswith("socket:["):
                    inode = int(target[8:-1])
                    owners.setdefault(inode, set()).add(f"{name} ({pid})")
        except OSError:
            continue                                  # a process we may not read, or one that just ended
    return owners


def interface_name(index):
    if index == 0:
        return "(no interface)"
    try:
        return socket.if_indextoname(index)
    except OSError:
        return f"index {index}"


owners = socket_owners()
rows = packet_sockets()
every_frame = 0
print(f"{'inode':>9}  {'type':10}  {'protocol':9}  {'interface':15}  process")
for inode, sock_type, protocol, index in rows:
    reads_all = sock_type == 3 and protocol == 0x0003
    every_frame += reads_all
    processes = ", ".join(sorted(owners.get(inode, []))) or "? (run with sudo to see it)"
    mark = "  <- reads every frame" if reads_all else ""
    print(f"{inode:>9}  {TYPES.get(sock_type, str(sock_type)):10}  "
          f"{PROTOCOLS.get(protocol, f'{protocol:#06x}'):9}  {interface_name(index):15}  {processes}{mark}")
print(f"\n{len(rows)} packet sockets, {every_frame} of them read every frame")
```

**Without and with `sudo` while the sniffer runs (no `--promisc`), the counter, and again after the sniffer stopped:**

```text
$ python3 find_sniffers.py
    inode  type        protocol   interface        process
     5716  SOCK_RAW    0x88cc     eth0             ? (run with sudo to see it)
   549311  SOCK_RAW    ETH_P_ALL  lab0             ? (run with sudo to see it)  <- reads every frame

2 packet sockets, 1 of them read every frame
$ sudo python3 find_sniffers.py
    inode  type        protocol   interface        process
     5716  SOCK_RAW    0x88cc     eth0             ? (run with sudo to see it)
   549311  SOCK_RAW    ETH_P_ALL  lab0             python3 (100857)  <- reads every frame

2 packet sockets, 1 of them read every frame
$ ip -d link show lab0 | grep -o 'promiscuity [0-9]*'
promiscuity 0
$ sudo python3 find_sniffers.py
    inode  type        protocol   interface        process
     5716  SOCK_RAW    0x88cc     eth0             ? (run with sudo to see it)

1 packet sockets, 0 of them read every frame
```

![ht2-running](screenshots/ht2-running.png)

1. While the sniffer ran.
   - **2a.** Inode **549311**, interface **`lab0`**, held by `python3 (100857)` and marked `<- reads every frame`.
   - **2b.** `? (run with sudo to see it)` for every socket.
   - **2c.** The counter only rises when a socket asks for promiscuous mode, and this sniffer never asked: it read `promiscuity 0` while the sniffer copied every frame `lab0` delivered. A packet socket is something every sniffer must hold, so the socket list finds it whatever its options. Naming the process means reading other processes' `/proc/<pid>/fd` links, which the kernel only lets the process's owner or root read, so without `sudo` the inodes cannot be matched to a process.

---

# Pair 2: Every Connection, in Both Directions

## Task 3: Rebuild Every Connection in Both Directions

```python
#!/usr/bin/env python3
# @starter streams.py
"""streams.py: rebuild every TCP connection in a capture, in both directions, and hash each direction"""
import hashlib
import struct
import sys

from flows import flow_key

SYN, ACK = 0x02, 0x10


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


def joined(segments):
    """The bytes of one direction, joined by offset, or None when the capture has a hole."""
    data = b""
    for offset in sorted(segments):
        if offset > len(data):
            return None
        data += segments[offset][len(data) - offset:]
    return data


if len(sys.argv) != 2:
    sys.exit("usage: python3 streams.py CAPTURE_FILE")

# One entry per connection, keyed by its flow key: the opener's direction, each direction's
# first data byte, and each direction's payloads by offset.
connections = {}
for frame in read_records(sys.argv[1]):
    segment = tcp_segment(frame)
    if segment is None:
        continue
    sequence, flags, payload = segment
    key, direction = flow_key(frame)
    if flags & (SYN | ACK) == SYN:
        connections[key] = {"opener": direction, "first": {direction: (sequence + 1) % 2**32},
                            "segments": {0: {}, 1: {}}}
        continue
    connection = connections.get(key)
    if connection is None:
        continue
    if flags & (SYN | ACK) == SYN | ACK:
        connection["first"][direction] = (sequence + 1) % 2**32
        continue
    if not payload or direction not in connection["first"]:
        continue
    offset = (sequence - connection["first"][direction]) % 2**32
    connection["segments"][direction][offset] = payload

for number, (key, connection) in enumerate(connections.items(), 1):
    protocol, a, b = key
    opener = connection["opener"]
    client, server = (a, b) if opener == 0 else (b, a)
    print(f"connection {number}: {client[0]}:{client[1]} > {server[0]}:{server[1]}")
    for name, direction in (("sent", opener), ("answered", 1 - opener)):
        data = joined(connection["segments"][direction])
        if data is None:
            print(f"  {name:8}  a hole in the capture: not rebuilt")
            continue
        output = f"stream{number}_{name}.bin"
        open(output, "wb").write(data)
        print(f"  {name:8}  {len(data):5} bytes  sha256 {hashlib.sha256(data).hexdigest()}  -> {output}")
```

```text
$ python3 streams.py uploads.pcap
connection 1: 10.10.3.20:35033 > 10.10.3.10:40404
  sent       1507 bytes  sha256 5b5708bfeaa111accb3c06548521266232c61b44696626cbb00748cd8705fee1  -> stream1_sent.bin
  answered     91 bytes  sha256 50632759e073984345c668eef50b00d81889d2ea4b4ae3ced86f8a74158cb293  -> stream1_answered.bin
connection 2: 10.10.3.20:44937 > 10.10.3.10:40404
  sent       1931 bytes  sha256 b8b189b6767ef632985679f265627230042e62167ffbc9414100a27a0b0989ca  -> stream2_sent.bin
  answered     91 bytes  sha256 cf1eff1196e3e64ff04ad9e5739b8b9574f7f4272b2cd42a86d1fe127fa29f76  -> stream2_answered.bin
connection 3: 10.10.3.20:35893 > 10.10.3.10:40404
  sent       2494 bytes  sha256 320415739be37f43695b26ee601dd00e28526ace0a108c677ec3f058dfd6a466  -> stream3_sent.bin
  answered     91 bytes  sha256 a657e595714d1c545c73ff41d8944823289007989025560ed276c7c044e51355  -> stream3_answered.bin
connection 4: 10.10.3.20:36871 > 10.10.3.10:40404
  sent       3019 bytes  sha256 f7daefa301f9a775374bfc90684cddc8884807134f4e1addf800fda9bc3c0f87  -> stream4_sent.bin
  answered     91 bytes  sha256 5bdf596ef1a8a6cfb43dee4f388ca8231ce229e8e97a26aae1a3d4470b599790  -> stream4_answered.bin
$ grep -n -E 'password|api_key' stream*_sent.bin
stream1_sent.bin:22:password = LabOnly-Payroll-Ledger-2026
stream2_sent.bin:20:password = LabOnly-Helpdesk-Tickets-2026
stream3_sent.bin:22:api_key = LabOnly-Monitoring-Token-2026
stream4_sent.bin:20:password = LabOnly-Fileshare-Sync-2026
$ cat stream*_answered.bin
stored 1507 bytes, sha256 5b5708bfeaa111accb3c06548521266232c61b44696626cbb00748cd8705fee1
stored 1931 bytes, sha256 b8b189b6767ef632985679f265627230042e62167ffbc9414100a27a0b0989ca
stored 2494 bytes, sha256 320415739be37f43695b26ee601dd00e28526ace0a108c677ec3f058dfd6a466
stored 3019 bytes, sha256 f7daefa301f9a775374bfc90684cddc8884807134f4e1addf800fda9bc3c0f87
```

![ht3](screenshots/ht3.png)

1. The rebuilt streams.
   - **3a.** **91** bytes on every connection: one receipt line.
   - **3b.** `stored 3019 bytes, sha256 f7daefa301f9a775374bfc90684cddc8884807134f4e1addf800fda9bc3c0f87`
   - **3c.** Lines **22, 20, 22, 20**, in connection order. Each receipt's size and hash equal what `streams.py` rebuilt for that upload, which checks the rebuild from inside the capture itself.
   - **3d.** Each side numbers its own bytes from its own random starting number. The answering side's starting number is in its SYN-ACK (the SYN-ACK's sequence number, plus 1 because the SYN counts as one); the client's SYN says nothing about the server's numbering.

## Task 4: Send the Uploads Encrypted, Then Read the Capture Again

**Step 1: the capture (left) of the encrypted uploads (right):**

```text
$ sudo python3 sniffer.py -i lab0 --promisc -f 'tcp port 40404' --flows -w enc.pcap
^C50 frames written to enc.pcap
protocol  endpoint A             endpoint B              A>B   B>A   bytes  seconds
TCP       10.10.3.10:40404       10.10.3.20:34389          6     8    4071    0.004
TCP       10.10.3.10:40404       10.10.3.20:39441          5     7    3411    0.004
TCP       10.10.3.10:40404       10.10.3.20:46045          5     7    2851    0.004
TCP       10.10.3.10:40404       10.10.3.20:38891          5     7    2435    0.005
0 frames not in a flow (not IPv4 or IPv6)
```

```text
$ python3 make_uploads.py --encrypt
listening: 10.10.3.10:40404
uploading 4 backups encrypted, one after another
done
```

![ht4-step1](screenshots/ht4-step1.png)

**Step 2:**

```text
$ python3 streams.py enc.pcap
connection 1: 10.10.3.20:38891 > 10.10.3.10:40404
  sent       1536 bytes  sha256 27166ecd88733670df8a29370d9b473ab4472660bc9c6ff09be50320fc7174c1  -> stream1_sent.bin
  answered     91 bytes  sha256 dbe371796dd5b647079551e8b066eb46045bb344770097fff6aebc612c3842f5  -> stream1_answered.bin
connection 2: 10.10.3.20:46045 > 10.10.3.10:40404
  sent       1952 bytes  sha256 e77d451cda6af1ce791daa4e9e6cd7b8dd3ac996801e127c08bd078392e7a403  -> stream2_sent.bin
  answered     91 bytes  sha256 07cddf0010a3694cb0d21c272160632ace8c4261008267b1a6467984f47ab609  -> stream2_answered.bin
connection 3: 10.10.3.20:39441 > 10.10.3.10:40404
  sent       2512 bytes  sha256 395744982980ce9bb12b2cced07217a267faecf38a95e35f5458445053d5c29e  -> stream3_sent.bin
  answered     91 bytes  sha256 860d912bf3155250f5537d062553147afdf9eba5b43ce1a09a7b9259f1a7509b  -> stream3_answered.bin
connection 4: 10.10.3.20:34389 > 10.10.3.10:40404
  sent       3040 bytes  sha256 d2c8298d861fe3ff48086295973bea6ed9ad3365c9563afe10aec2719194ed0c  -> stream4_sent.bin
  answered     91 bytes  sha256 8a8ad613a58760a7f8a5059bd16f677012a3a21753107554182fd0436616db76  -> stream4_answered.bin
$ grep -c -E 'password|api_key' stream*_sent.bin
stream1_sent.bin:0
stream2_sent.bin:0
stream3_sent.bin:0
stream4_sent.bin:0
$ cat stream*_answered.bin
stored 1536 bytes, sha256 27166ecd88733670df8a29370d9b473ab4472660bc9c6ff09be50320fc7174c1
stored 1952 bytes, sha256 e77d451cda6af1ce791daa4e9e6cd7b8dd3ac996801e127c08bd078392e7a403
stored 2512 bytes, sha256 395744982980ce9bb12b2cced07217a267faecf38a95e35f5458445053d5c29e
stored 3040 bytes, sha256 d2c8298d861fe3ff48086295973bea6ed9ad3365c9563afe10aec2719194ed0c
$ head -c 8 stream1_sent.bin; echo
Salted__
```

![ht4-step2](screenshots/ht4-step2.png)

**Step 3: each Task 3 plaintext length through the rule `16 + 16 × (n // 16 + 1)`:**

```text
$ python3 -c 'for n in (1507,1931,2494,3019,): print(n, "->", 16 + 16 * (n // 16 + 1))'
1507 -> 1536
1931 -> 1952
2494 -> 2512
3019 -> 3040
```

![ht4-step3](screenshots/ht4-step3.png)

1. The encrypted capture.
   - **4a.** **1536, 1952, 2512, 3040**.
   - **4b.** **Yes**: every `sent` hash equals the hash in its receipt.
2. The length rule.
   - **4c.** **1536** (from 1507: 16 + 16 × (94 + 1)). All four computed lengths equal the `sent` lengths.
3. Short answers.
   - **4d.** The flow table and the rebuild still showed each upload's endpoints, client port and time, and its exact size (and so which backup it was), and the receipts in full. To stop the lengths naming the backups, pad every upload to one fixed size, or a few size buckets, before encrypting; better still, send them all inside one encrypted channel such as TLS or a VPN, which also hides the separate connections and their timing.
   - **4e.** Each receipt states the stored size and the SHA-256 of what was uploaded, so anyone capturing them learns that four uploads succeeded, their sizes, and hashes that identify those exact files. Encrypting the whole connection in both directions, TLS or an SSH tunnel rather than encrypting only the file, would protect the receipts as well as the uploads.

---

## Anything that failed

- Nothing failed in the final runs. The client ports and the encrypted hashes differ on every run; the plaintext hashes and all lengths are fixed by the backups.

## AI Assistance

- **Tool:** Claude (Anthropic), via Claude Code.
- **What it did:** set up the lab environment, assisted through code implementations, and drafted the answers.
- **What I did myself:** prompting, implementation, running the code, and taking screenshots from outputs.
