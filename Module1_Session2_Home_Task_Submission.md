# Module 1 · Session 2 — Home Task Submission

## The Python Networking Stack

**Name:** Yasser Mohamed Ismail

**Date:** 26 November 2026

> **Run environment.** Every run below was made as the user `yasser` in a GitHub Codespace (Ubuntu 24.04, Python 3.14) standing in for the Kali VM, in `~/cyberlabs/Module1-Network-Attacks-and-Defense/Session2` with its `.venv`. Tasks 1 and 2 ran on loopback. For Tasks 3 and 4 the peer is the same Ubuntu container as in the Practical Guide, `10.0.2.6`, on the bridge `cyberlab0`, where this machine is `10.0.2.15`. Prompts are shortened to `(.venv) $`. See **AI Assistance** at the end.

---

## Task 1: Read the Server Name from a TLS First Flight

```python
# @starter sni_reader.py
"""sni_reader.py: accept one TLS client and read the server name from its first flight"""
import socket
import struct


def recv_exact(conn, count):
    """Read exactly count bytes, as in the Practical Guide's framed client."""
    data = b""
    while len(data) < count:
        chunk = conn.recv(count - len(data))
        if chunk == b"":
            raise ConnectionError("the client closed before the record ended")
        data += chunk
    return data


def server_name_from(hello):
    """Walk a ClientHello to its server_name extension and return the name."""
    offset = 4 + 2 + 32  # handshake header, legacy_version, random
    # Each variable field starts with its own length: 1, 2 and 1 bytes.
    offset += 1 + hello[offset]                                         # legacy_session_id
    offset += 2 + struct.unpack("!H", hello[offset:offset + 2])[0]      # cipher_suites
    offset += 1 + hello[offset]                                         # legacy_compression_methods
    extensions_end = offset + 2 + struct.unpack("!H", hello[offset:offset + 2])[0]
    offset += 2
    while offset < extensions_end:
        extension_type, extension_length = struct.unpack("!HH", hello[offset:offset + 4])
        offset += 4
        if extension_type == 0:
            # list length (2), name type (1), name length (2), then the name
            name_length = struct.unpack("!H", hello[offset + 3:offset + 5])[0]
            return hello[offset + 5:offset + 5 + name_length].decode("ascii")
        offset += extension_length
    return None


listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind(("127.0.0.1", 8444))
listener.listen()
print("listening on", listener.getsockname())
conn, client_address = listener.accept()
with conn:
    record_header = recv_exact(conn, 5)
    record_type, record_version, record_length = struct.unpack("!BHH", record_header)
    print(f"record type {record_type}, version 0x{record_version:04x}, length {record_length}")
    client_hello = recv_exact(conn, record_length)
    print("handshake type", client_hello[0])
    print("server_name:", server_name_from(client_hello))
listener.close()
```

**With `-servername peer.lab`: the reader (left) and `openssl s_client` (right):**

```text
(.venv) $ python3 sni_reader.py
listening on ('127.0.0.1', 8444)
record type 22, version 0x0301, length 1536
handshake type 1
server_name: peer.lab
```

![ht1-name](screenshots/ht1-name.png)

**With `-noservername`:**

```text
(.venv) $ python3 sni_reader.py
listening on ('127.0.0.1', 8444)
record type 22, version 0x0301, length 1519
handshake type 1
server_name: None
```

![ht1-noname](screenshots/ht1-noname.png)

1. The run with `-servername peer.lab`.
   - **1a.** Record type **22** (handshake).
   - **1b.** Version **`0x0301`**: TLS clients put the legacy value of TLS 1.0 in the first record's header; the real versions are negotiated inside the ClientHello.
   - **1c.** Length **1536**. The exact length depends on the OpenSSL version, as the guide warns.
2. The run with `-noservername`.
   - **2a.** `server_name: None`
   - **2b.** Length **1519**.
   - **2c.** **17** bytes shorter: the whole `server_name` extension: 4 bytes of extension type and length, 2 of list length, 1 of name type, 2 of name length, and the 8 bytes of `peer.lab`.

---

## Task 2: Detect a Datagram That Was Cut Short

```python
"""trunc_detector.py: tell a whole datagram from one cut short by a fixed 64-byte buffer"""
import socket

ADDRESS = ("127.0.0.1", 8090)
BUFFER_SIZE = 64

truncated = 0
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
    receiver.bind(ADDRESS)
    print("listening on", receiver.getsockname(), "with a", BUFFER_SIZE, "byte buffer")
    while True:
        # Peek: the datagram stays queued, and Linux returns its real length.
        real_length = receiver.recv_into(bytearray(1), 1, socket.MSG_PEEK | socket.MSG_TRUNC)
        data, _, msg_flags, sender = receiver.recvmsg(BUFFER_SIZE)
        if data == b"END":
            print("END received")
            break
        if msg_flags & socket.MSG_TRUNC:
            truncated += 1
            print(f"TRUNCATED  kept {len(data)} of {real_length} bytes from {sender}")
        else:
            print(f"complete   {len(data)} bytes from {sender}")

print(f"{truncated} datagrams were truncated")
```

**The detector (left) and the sender (right):**

```text
(.venv) $ python3 trunc_detector.py
listening on ('127.0.0.1', 8090) with a 64 byte buffer
complete   12 bytes from ('127.0.0.1', 36783)
complete   64 bytes from ('127.0.0.1', 36783)
TRUNCATED  kept 64 of 65 bytes from ('127.0.0.1', 36783)
TRUNCATED  kept 64 of 300 bytes from ('127.0.0.1', 36783)
TRUNCATED  kept 64 of 1200 bytes from ('127.0.0.1', 36783)
END received
3 datagrams were truncated
```

```text
(.venv) $ python3 -c "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); [s.sendto(b'x' * n, ('127.0.0.1', 8090)) for n in (12, 64, 65, 300, 1200)]; s.sendto(b'END', ('127.0.0.1', 8090))"
```

![ht2](screenshots/ht2.png)

**Notes for the Task 2 questions**

- The 12- and 64-byte datagrams are complete; the 65-, 300- and 1200-byte ones are reported `TRUNCATED` with their real lengths, and the count is 3.
- The 64-byte datagram fills the buffer exactly and is *not* truncated, while the 65-byte one fills it the same way and is: comparing `len(data)` with the buffer size cannot tell them apart, so the detector decides only from the `MSG_TRUNC` bit in `recvmsg`'s `msg_flags`, and learns the real length from a `MSG_PEEK | MSG_TRUNC` receive, which leaves the datagram queued.

---

## Task 3: Write the IPv4 Header with IP_HDRINCL

```python
# @starter hdrincl_echo.py
"""hdrincl_echo.py: send an ICMP echo request whose IPv4 header the program writes"""
import socket
import struct
import sys

IDENTIFIER = 0x4321
SEQUENCE = 1
PAYLOAD = b"hdrincl"


def checksum(data):
    """The Internet checksum (RFC 1071), as in Module 1 Session 1."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def own_address(peer_address):
    """Ask the kernel which of this machine's addresses reaches peer_address."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect((peer_address, 9))  # a UDP connect sends nothing
        return probe.getsockname()[0]


def build_request():
    """The echo request of the Practical Guide's Exercise 9, with this task's values."""
    header = struct.pack("!BBHHH", 8, 0, 0, IDENTIFIER, SEQUENCE)
    request_checksum = checksum(header + PAYLOAD)
    return struct.pack("!BBHHH", 8, 0, request_checksum, IDENTIFIER, SEQUENCE) + PAYLOAD


if len(sys.argv) != 2:
    sys.exit("usage: sudo python3 hdrincl_echo.py PEER_ADDRESS")
peer_address = sys.argv[1]
client_address = own_address(peer_address)

# Total length, identification and checksum are 0: Linux fills them in.
ip_header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 0, 0, 0, 64, socket.IPPROTO_ICMP, 0,
                        socket.inet_aton(client_address), socket.inet_aton(peer_address))
print("IPv4 header written:", ip_header.hex(" "))

with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as raw_socket:
    raw_socket.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    raw_socket.settimeout(2.0)
    print("sent", raw_socket.sendto(ip_header + build_request(), (peer_address, 0)), "bytes")
    while True:
        reply, (source_address, _) = raw_socket.recvfrom(65535)
        header_length = (reply[0] & 0x0F) * 4
        icmp = reply[header_length:]
        reply_type, code, _, identifier, sequence = struct.unpack("!BBHHH", icmp[:8])
        if (source_address == peer_address and reply_type == 0
                and identifier == IDENTIFIER and sequence == SEQUENCE):
            break

reply_destination = socket.inet_ntoa(reply[16:20])
print("reply IPv4 header:  ", reply[:header_length].hex(" "))
print("reply from", source_address, "to", reply_destination)
print("ICMP type", reply_type, "code", code, "data:", icmp[8:])
```

```text
(.venv) $ sudo python3 hdrincl_echo.py 10.0.2.6
IPv4 header written: 45 00 00 00 00 00 00 00 40 01 00 00 0a 00 02 0f 0a 00 02 06
sent 35 bytes
reply IPv4 header:   45 00 00 23 d0 0a 00 00 40 01 92 bb 0a 00 02 06 0a 00 02 0f
reply from 10.0.2.6 to 10.0.2.15
ICMP type 0 code 0 data: b'hdrincl'
```

![ht3](screenshots/ht3.png)

3. The reply's IPv4 header.
   - **3a.** **35** bytes: the 20-byte header the program wrote, the 8-byte ICMP header and the 7 bytes of `hdrincl`.
   - **3b.** Total length `00 23` = **35**.
   - **3c.** Identification **`0xd00a`**. The header the program wrote shows `00 00` in its total length, identification and checksum, which Linux filled in before sending.
   - **3d.** Destination **`10.0.2.15`**, this machine's own address, the source the program wrote.

---

## Task 4: Send a Complete Ethernet Frame with AF_PACKET

**The peer's MAC from the neighbor table:**

```text
(.venv) $ ping -c 1 10.0.2.6
PING 10.0.2.6 (10.0.2.6) 56(84) bytes of data.
64 bytes from 10.0.2.6: icmp_seq=1 ttl=64 time=0.054 ms

--- 10.0.2.6 ping statistics ---
1 packets transmitted, 1 received, 0% packet loss, time 0ms
rtt min/avg/max/mdev = 0.054/0.054/0.054/0.000 ms
(.venv) $ ip neigh show 10.0.2.6
10.0.2.6 dev cyberlab0 lladdr 4e:6c:dd:be:08:8c DELAY 
(.venv) $ ip -br -4 addr show cyberlab0
cyberlab0        UP             10.0.2.15/24 
```

```python
"""frame_echo.py: send a whole Ethernet frame carrying an ICMP echo request over AF_PACKET"""
import socket
import struct
import sys
import time

IDENTIFIER = 0x5678
SEQUENCE = 1
PAYLOAD = b"frame"
ETH_P_IP = 0x0800


def checksum(data):
    """The Internet checksum (RFC 1071)."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def own_address(peer_address):
    """Ask the kernel which of this machine's addresses reaches peer_address."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.connect((peer_address, 9))
        return probe.getsockname()[0]


if len(sys.argv) != 4:
    sys.exit("usage: sudo python3 frame_echo.py INTERFACE PEER_ADDRESS PEER_MAC")
interface, peer_address, peer_mac_text = sys.argv[1:4]
peer_mac = bytes.fromhex(peer_mac_text.replace(":", ""))

frame_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
frame_socket.bind((interface, 0))
own_mac = frame_socket.getsockname()[4]
client_address = own_address(peer_address)

# ICMP echo request, checksum over header and data.
icmp_zero = struct.pack("!BBHHH", 8, 0, 0, IDENTIFIER, SEQUENCE)
icmp = struct.pack("!BBHHH", 8, 0, checksum(icmp_zero + PAYLOAD), IDENTIFIER, SEQUENCE) + PAYLOAD

# IPv4 header with the total length and checksum computed here: nothing fills them in.
total_length = 20 + len(icmp)
ip_zero = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_length, 0x5678, 0x4000, 64,
                      socket.IPPROTO_ICMP, 0,
                      socket.inet_aton(client_address), socket.inet_aton(peer_address))
ip_header = ip_zero[:10] + struct.pack("!H", checksum(ip_zero)) + ip_zero[12:]

ethernet = struct.pack("!6s6sH", peer_mac, own_mac, ETH_P_IP)
frame = ethernet + ip_header + icmp
print(f"from {own_mac.hex(':')} {client_address} to {peer_mac.hex(':')} {peer_address} on {interface}")
print("sent", frame_socket.send(frame), "bytes")

frame_socket.settimeout(2.0)
deadline = time.monotonic() + 2.0
while True:
    frame_socket.settimeout(max(deadline - time.monotonic(), 0.001))
    reply = frame_socket.recv(65535)
    if len(reply) < 42 or reply[12:14] != b"\x08\x00" or reply[23] != socket.IPPROTO_ICMP:
        continue
    header_length = (reply[14] & 0x0F) * 4
    icmp_at = 14 + header_length
    reply_type, _, _, identifier, _ = struct.unpack("!BBHHH", reply[icmp_at:icmp_at + 8])
    if socket.inet_ntoa(reply[26:30]) == peer_address and reply_type == 0 and identifier == IDENTIFIER:
        break
frame_socket.close()

reply_total = struct.unpack("!H", reply[16:18])[0]
print("reply frame:", len(reply), "bytes")
print("source MAC", reply[6:12].hex(":"), "EtherType", reply[12:14].hex())
print("ICMP type", reply_type)
print("IPv4 header checksum verifies:", checksum(reply[14:14 + header_length]) == 0)
print("data:", reply[icmp_at + 8:14 + reply_total])
```

**Without and with `sudo`:**

```text
(.venv) $ python3 frame_echo.py cyberlab0 10.0.2.6 4e:6c:dd:be:08:8c
Traceback (most recent call last):
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session2/frame_echo.py", line 35, in <module>
    frame_socket = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_IP))
  File "/usr/local/python/current/lib/python3.14/socket.py", line 236, in __init__
    _socket.socket.__init__(self, family, type, proto, fileno)
    ~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
PermissionError: [Errno 1] Operation not permitted
(.venv) $ sudo python3 frame_echo.py cyberlab0 10.0.2.6 4e:6c:dd:be:08:8c
from 06:72:d8:23:07:b8 10.0.2.15 to 4e:6c:dd:be:08:8c 10.0.2.6 on cyberlab0
sent 47 bytes
reply frame: 47 bytes
source MAC 4e:6c:dd:be:08:8c EtherType 0800
ICMP type 0
IPv4 header checksum verifies: True
data: b'frame'
```

![ht4](screenshots/ht4.png)

4. The `sudo` run.
   - **4a.** **47** bytes: 14 (Ethernet) + 20 (IPv4) + 8 (ICMP) + 5 (`frame`).
   - **4b.** **47** bytes: the same sizes back. The reply came from the peer's MAC with EtherType `0800`, ICMP type 0, an IPv4 checksum that verifies, and the data `b'frame'`. Its source MAC is what the peer wrote; nothing in a frame proves who sent it.

---

## Anything that failed

- Nothing failed in the final runs. Task 4 uses the bridge `cyberlab0` (this machine's side of the lab network) where Kali would use its CyberLab interface.

## AI Assistance

- **Tool:** Claude (Anthropic), via Claude Code.
- **What it did:** set up the lab environment, assisted through code implementations, and drafted the answers.
- **What I did myself:** prompting, implementation, running the code, and taking screenshots from outputs.
