# Module 1 · Session 2 — Practical Guide Submission

## The Python Networking Stack

**Name:** Yasser Mohamed Ismail

**Date:** 26 November 2026

> **Run environment.** Every run below was made as the user `yasser` in a GitHub Codespace (Ubuntu 24.04, Python 3.14) standing in for the Kali VM, in `~/cyberlabs/Module1-Network-Attacks-and-Defense/Session2` with its `.venv`. The **peer** is an Ubuntu 24.04 container (Python 3.12.3) standing in for the Module 0 Ubuntu server, reached as `ssh lab` (user `yasser`) on its own network: the peer is `10.0.2.6` and this machine `10.0.2.15`, on the bridge `cyberlab0`. Prompts are shortened to `(.venv) $` for this machine and `peer $` for the peer. See **AI Assistance** at the end.

---

## Setup: the lab check

**This machine:**

```text
(.venv) $ which python3
/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session2/.venv/bin/python3
(.venv) $ ip -br -4 addr
lo               UNKNOWN        127.0.0.1/8 
eth0             UP             10.0.10.152/16 metric 100 
docker0          DOWN           172.17.0.1/16 
lab0             UP             10.10.3.1/24 
cyberlab0        UP             10.0.2.15/24 
(.venv) $ python3 --version
Python 3.14.2
```

**The peer (right) and the ping (left):**

```text
$ ssh lab
Welcome to Ubuntu 24.04.5 LTS (GNU/Linux 6.8.0-1070-azure x86_64)

 * Documentation:  https://help.ubuntu.com
 * Management:     https://landscape.canonical.com
 * Support:        https://ubuntu.com/pro

This system has been minimized by removing packages and content that are
not required on a system that users do not log into.

To restore this content, you can run the 'unminimize' command.
peer $ ip -br -4 addr
lo               UNKNOWN        127.0.0.1/8 
eth0@if28        UP             10.0.2.6/24 
peer $ python3 --version
Python 3.12.3
peer $ mkdir -p ~/Session2 && cd ~/Session2
```

```text
(.venv) $ ping -c 3 10.0.2.6
PING 10.0.2.6 (10.0.2.6) 56(84) bytes of data.
64 bytes from 10.0.2.6: icmp_seq=1 ttl=64 time=0.052 ms
64 bytes from 10.0.2.6: icmp_seq=2 ttl=64 time=0.024 ms
64 bytes from 10.0.2.6: icmp_seq=3 ttl=64 time=0.038 ms

--- 10.0.2.6 ping statistics ---
3 packets transmitted, 3 received, 0% packet loss, time 2068ms
rtt min/avg/max/mdev = 0.024/0.038/0.052/0.011 ms
```

![setup](screenshots/setup.png)

Addresses: this machine (standing in for Kali) **`10.0.2.15`**, the peer **`10.0.2.6`**; `ping` reports `3 received`.

---

## Exercise 1: A TCP Server and Client on Two Machines

**`tcp_server.py`:**

```python
# @starter tcp_server.py
"""tcp_server.py: accept one TCP client, answer its message, and wait for it to close"""
import socket
import sys

PORT = 8080

if len(sys.argv) != 2:
    sys.exit("usage: python3 tcp_server.py BIND_ADDRESS")
bind_address = sys.argv[1]

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.bind((bind_address, PORT))
    listener.listen()
    print("listening on", listener.getsockname())

    conn, client_address = listener.accept()
    with conn:
        print("accepted", client_address)
        print("listener fd", listener.fileno(), "connection fd", conn.fileno())
        request = conn.recv(1024)
        print("server got", request)
        conn.sendall(b"OK")
        while conn.recv(1024):
            pass
        print("the client closed the connection")
```

**`tcp_client.py`:**

```python
# @starter tcp_client.py
"""tcp_client.py: connect to the peer's server, send one message, and hold the connection open"""
import socket
import sys

PORT = 8080

if len(sys.argv) != 2:
    sys.exit("usage: python3 tcp_client.py PEER_ADDRESS")
peer_address = sys.argv[1]

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
    client_socket.connect((peer_address, PORT))
    print("connected from", client_socket.getsockname(), "to", client_socket.getpeername())
    client_socket.sendall(b"hello")
    print("client got", client_socket.recv(1024))
    input("connection open: read it with ss, then press Enter to close ")
```

**This machine (left), the server on the peer (middle), and `ss` (right):**

```text
(.venv) yasser@codespaces-46120a:~/cyberlabs/Module1-Network-Attacks-and-Defens
(.venv) $ ip -br -4 addr show cyberlab0
cyberlab0        UP             10.0.2.15/24 
(.venv) $ ssh lab ip -br -4 addr
lo               UNKNOWN        127.0.0.1/8 
eth0@if28        UP             10.0.2.6/24 
(.venv) $ scp tcp_server.py lab:Session2/
tcp_server.py                                100%  822     2.5MB/s   00:00    
(.venv) $ python3 tcp_client.py 10.0.2.6
connected from ('10.0.2.15', 43004) to ('10.0.2.6', 8080)
client got b'OK'
connection open: read it with ss, then press Enter to close 
```

```text
peer $ python3 tcp_server.py 10.0.2.6
listening on ('10.0.2.6', 8080)
accepted ('10.0.2.15', 43004)
listener fd 3 connection fd 4
server got b'hello'
the client closed the connection
```

```text
$ ss -tnp state established dst 10.0.2.6:8080
Recv-Q    Send-Q       Local Address:Port        Peer Address:Port   Process    
0         0                10.0.2.15:43004           10.0.2.6:8080    users:(("python3",pid=75572,fd=3))
$ ssh lab "ss -tnp state established sport = :8080"
Recv-Q Send-Q Local Address:Port Peer Address:Port Process
0      0           10.0.2.6:8080    10.0.2.15:43004 users:(("python3",pid=97,fd=4))
```

![ex1-open](screenshots/ex1-open.png)

**Step 6: the server bound to loopback on the peer:**

```text
peer $ python3 tcp_server.py 127.0.0.1
listening on ('127.0.0.1', 8080)
```

```text
(.venv) $ python3 tcp_client.py 10.0.2.6
Traceback (most recent call last):
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session2/tcp_client.py", line 13, in <module>
    client_socket.connect((peer_address, PORT))
    ~~~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^
ConnectionRefusedError: [Errno 111] Connection refused
(.venv) $ ssh lab "ss -tln sport = :8080"
State  Recv-Q Send-Q Local Address:Port Peer Address:PortProcess
LISTEN 0      128        127.0.0.1:8080      0.0.0.0:*          
```

![ex1-loopback](screenshots/ex1-loopback.png)

1. The connection, as this machine's `ss` lists it.
   - **1a.** This machine's end: **`10.0.2.15:43004`** (an ephemeral port).
   - **1b.** The peer's end: **`10.0.2.6:8080`**.
2. The server's file descriptors.
   - **2a.** The listener holds **3**.
   - **2b.** The connected socket from `accept` holds **4**: a new socket for this one client, while the listener stays as it was.
3. The loopback run.
   - **3a.** `ConnectionRefusedError: [Errno 111] Connection refused`
   - **3b.** `127.0.0.1:8080`: the listener exists only on the peer's loopback, so a connection arriving at `10.0.2.6:8080` finds nothing listening and is refused.

---

## Exercise 2: Restoring Message Boundaries with a Length Prefix

**`framed_server.py`** and **`naive_client.py`** are the guide's, saved as given.

**`framed_client.py`:**

```python
# @starter framed_client.py
"""framed_client.py: read and write length-prefixed messages on a stream socket"""
import socket
import struct
import sys

PORT = 8081


def recv_exact(sock, count):
    """Return exactly count bytes, calling recv as often as it takes."""
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if chunk == b"":
            raise ConnectionError("the peer closed the connection")
        data += chunk
    return data


def recv_msg(sock):
    """Read one message: a 4-byte big-endian length, then that many bytes."""
    (length,) = struct.unpack("!I", recv_exact(sock, 4))
    return recv_exact(sock, length).decode("utf-8")


def send_msg(sock, text):
    """Send one message: its encoded length first, then its bytes."""
    body = text.encode("utf-8")
    sock.sendall(struct.pack("!I", len(body)) + body)


if len(sys.argv) != 2:
    sys.exit("usage: python3 framed_client.py PEER_ADDRESS")
peer_address = sys.argv[1]

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
    client_socket.connect((peer_address, PORT))
    for number in range(1, 4):
        print(f"message {number}:", repr(recv_msg(client_socket)))
    send_msg(client_socket, "BYE")
    print("reply:", repr(recv_msg(client_socket)))
    try:
        recv_msg(client_socket)
    except ConnectionError as error:
        print("next read:", error)
```

**Both clients:**

```text
(.venv) $ scp framed_server.py lab:Session2/
framed_server.py                                                                      100% 2141     4.3MB/s   00:00    
(.venv) $ python3 naive_client.py 10.0.2.6
one recv returned 3 bytes: b'\x00\x00\x00'
(.venv) $ python3 framed_client.py 10.0.2.6
message 1: 'LOGIN alice'
message 2: 'café'
message 3: 'QUIT'
reply: 'BYE received'
next read: the peer closed the connection
```

**The server on the peer:**

```text
peer $ python3 framed_server.py 10.0.2.6
listening on ('10.0.2.6', 8081)
accepted ('10.0.2.15', 39442)
[Errno 32] Broken pipe
closed ('10.0.2.15', 39442)
accepted ('10.0.2.15', 39444)
client said 'BYE'
closed ('10.0.2.15', 39444)
```

![ex2](screenshots/ex2.png)

1. The one-`recv` client.
   - **1a.** **3** bytes.
   - **1b.** `b'\x00\x00\x00'`: the first three bytes of the first message's 4-byte length prefix, not a message at all. (The server's `Broken pipe` line is this client closing after its one read.)
2. The message `café`.
   - **2a.** `00 00 00 05`.
   - **2b.** **4** characters.
   - **2c.** **5** bytes: `é` is two bytes in UTF-8 (`c3 a9`), which is why the prefix counts encoded bytes, never characters.

---

## Exercise 3: Refused, Timed Out or Open: One Connection Attempt

```python
# @starter probe.py
"""probe.py: classify one TCP connection attempt as open, refused or timed out"""
import socket
import sys
import time


def probe(host, port, timeout):
    """Try one connection and say how it ended, with the exception that ended it."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe_socket:
        probe_socket.settimeout(timeout)
        try:
            probe_socket.connect((host, port))
        except ConnectionRefusedError as error:
            return f"refused ({type(error).__name__}, errno {error.errno})"
        except TimeoutError as error:
            return f"timed out ({type(error).__name__}, errno {error.errno})"
        except OSError as error:
            return f"failed ({type(error).__name__}, errno {error.errno})"
        return "open"


if len(sys.argv) not in (3, 4):
    sys.exit("usage: python3 probe.py HOST PORT [TIMEOUT_SECONDS]")
host, port = sys.argv[1], int(sys.argv[2])
timeout = float(sys.argv[3]) if len(sys.argv) == 4 else 2.0

start = time.perf_counter()
outcome = probe(host, port, timeout)
print(f"{host}:{port} {outcome} after {(time.perf_counter() - start) * 1000:.1f} ms")
```

**The probes (left), the web server on the peer (middle) and the firewall rule (right):**

```text
(.venv) yasser@codespaces-46120a:~/cyberlabs/Module1-Network-Attacks-and-Defens
(.venv) $ python3 probe.py 10.0.2.6 8082
10.0.2.6:8082 open after 0.1 ms
(.venv) $ python3 probe.py 10.0.2.6 8083
10.0.2.6:8083 refused (ConnectionRefusedError, errno 111) after 0.1 ms
(.venv) $ python3 probe.py 10.0.2.6 8084
10.0.2.6:8084 timed out (TimeoutError, errno None) after 2001.9 ms
(.venv) $ python3 probe.py 10.0.2.6 8084
10.0.2.6:8084 refused (ConnectionRefusedError, errno 111) after 0.1 ms
```

```text
peer $ sudo iptables -I INPUT -p tcp --dport 8084 -j DROP
peer $ sudo iptables -L INPUT -n
# Warning: iptables-legacy tables present, use iptables-legacy to see them
Chain INPUT (policy ACCEPT)
target     prot opt source               destination         
DROP       6    --  0.0.0.0/0            0.0.0.0/0            tcp dpt:8084
peer $ sudo iptables -D INPUT -p tcp --dport 8084 -j DROP
peer $ sudo iptables -L INPUT -n
# Warning: iptables-legacy tables present, use iptables-legacy to see them
Chain INPUT (policy ACCEPT)
target     prot opt source               destination         
```

![ex3-probes](screenshots/ex3-probes.png)

![ex3-after](screenshots/ex3-after.png)

1. The three probes, with the rule in place.
   - **1a.** 8082: **open**.
   - **1b.** After **0.1 ms**.
   - **1c.** 8083: **refused** (`ConnectionRefusedError`, errno 111).
   - **1d.** After **0.1 ms**: the peer's kernel answered at once with a reset.
   - **1e.** 8084: **timed out** (`TimeoutError`, errno `None`).
   - **1f.** After **2001.9 ms**: the 2-second deadline, since the dropped packets got no answer at all.
2. After the rule was removed.
   - **2a.** **Refused**, after 0.1 ms: with nothing dropping its packets, 8084 is just a closed port. `iptables -L INPUT -n` lists no rule at the end.

---

## Exercise 4: Wrapping the Client in TLS

**The certificate, and copying it to the peer:**

```text
(.venv) $ openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj "/CN=peer.lab" -addext "subjectAltName=DNS:peer.lab" -keyout peer.key -out peer.crt 2>&1 | tail -2
.....+.+..+....+.....+.+..+.+......+........+......+....+...+.....+.......+......+.....+..........+......+...+.....+...+............+......+....+..+....+++++++++++++++++++++++++++++++++++++++*..+.+++++++++++++++++++++++++++++++++++++++*.....+....+...+...+.........+...+..+...............+.............+......+...............+..+...+......+...............+......+...++++++
-----
(.venv) $ openssl x509 -in peer.crt -noout -subject -ext subjectAltName -enddate
subject=CN=peer.lab
X509v3 Subject Alternative Name: 
    DNS:peer.lab
notAfter=Nov 23 00:24:55 2036 GMT
(.venv) $ scp peer.crt peer.key lab:Session2/
peer.crt                                                                                                                                                                                                      100% 1139     4.5MB/s   00:00    
peer.key                                                                                                                                                                                                      100% 1704     5.3MB/s   00:00    
(.venv) $ rm peer.key
(.venv) $ scp tls_server.py lab:Session2/
tls_server.py                                                                                                                                                                                                 100% 1380     4.0MB/s   00:00    
```

**`tls_client.py`:**

```python
# @starter tls_client.py
"""tls_client.py: connect to the peer over TLS, checking its certificate and its name"""
import socket
import ssl
import sys

PORT = 8443

if len(sys.argv) not in (3, 4):
    sys.exit("usage: python3 tls_client.py PEER_ADDRESS SERVER_NAME [CA_FILE]")
peer_address, server_name = sys.argv[1], sys.argv[2]
ca_file = sys.argv[3] if len(sys.argv) == 4 else None

# Both checks on: the certificate must trace to ca_file, and carry server_name.
client_context = ssl.create_default_context(cafile=ca_file)

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client_socket:
    with client_context.wrap_socket(client_socket, server_hostname=server_name) as tls_socket:
        tls_socket.connect((peer_address, PORT))
        print("version:", tls_socket.version())
        print("cipher suite:", tls_socket.cipher()[0])
        tls_socket.sendall(b"hello")
        print("client got", tls_socket.recv(1024))
```

**The three client runs:**

```text
(.venv) $ python3 tls_client.py 10.0.2.6 peer.lab peer.crt
version: TLSv1.3
cipher suite: TLS_AES_256_GCM_SHA384
client got b'OK over TLS'
(.venv) $ python3 tls_client.py 10.0.2.6 peer.lab
Traceback (most recent call last):
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session2/tls_client.py", line 19, in <module>
    tls_socket.connect((peer_address, PORT))
    ~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/python/current/lib/python3.14/ssl.py", line 1405, in connect
    self._real_connect(addr, False)
    ~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^
  File "/usr/local/python/current/lib/python3.14/ssl.py", line 1396, in _real_connect
    self.do_handshake()
    ~~~~~~~~~~~~~~~~~^^
  File "/usr/local/python/current/lib/python3.14/ssl.py", line 1372, in do_handshake
    self._sslobj.do_handshake()
    ~~~~~~~~~~~~~~~~~~~~~~~~~^^
ssl.SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: self-signed certificate (_ssl.c:1081)
(.venv) $ python3 tls_client.py 10.0.2.6 other.lab peer.crt
Traceback (most recent call last):
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session2/tls_client.py", line 19, in <module>
    tls_socket.connect((peer_address, PORT))
    ~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/python/current/lib/python3.14/ssl.py", line 1405, in connect
    self._real_connect(addr, False)
    ~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^
  File "/usr/local/python/current/lib/python3.14/ssl.py", line 1396, in _real_connect
    self.do_handshake()
    ~~~~~~~~~~~~~~~~~^^
  File "/usr/local/python/current/lib/python3.14/ssl.py", line 1372, in do_handshake
    self._sslobj.do_handshake()
    ~~~~~~~~~~~~~~~~~~~~~~~~~^^
ssl.SSLCertVerificationError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed: Hostname mismatch, certificate is not valid for 'other.lab'. (_ssl.c:1081)
```

**The server on the peer:**

```text
peer $ python3 tls_server.py 10.0.2.6
listening on ('10.0.2.6', 8443)
('10.0.2.15', 43274) TLSv1.3 got b'hello'
('10.0.2.15', 43278) handshake failed: [SSL: TLSV1_ALERT_UNKNOWN_CA] tlsv1 alert unknown ca (_ssl.c:1000)
('10.0.2.15', 43284) handshake failed: [SSL: SSLV3_ALERT_BAD_CERTIFICATE] sslv3 alert bad certificate (_ssl.c:1000)
```

![ex4](screenshots/ex4.png)

1. The two failing runs.
   - **1a.** Without a CA file: `self-signed certificate`: only the system's built-in authorities were trusted, and none of them signed `peer.crt`.
   - **1b.** With `other.lab`: `Hostname mismatch, certificate is not valid for 'other.lab'.`: the certificate is trusted, but its `subjectAltName` is only `DNS:peer.lab`.

---

## Exercise 5: One Thread per Client, and the Lock It Needs

**`threaded_server.py`:**

```python
# @starter threaded_server.py
"""threaded_server.py: the same handler, run in one thread per connection"""
import socket
import sys
import threading
import time

PORT = 8086


def handle(conn, client_address):
    """Serve one connection: read the request, work for one second, reply."""
    with conn:
        try:
            request = conn.recv(1024)
            time.sleep(1.0)
            conn.sendall(b"done: " + request)
        except OSError as error:
            print(client_address, error)


if len(sys.argv) != 2:
    sys.exit("usage: python3 threaded_server.py BIND_ADDRESS")
bind_address = sys.argv[1]

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((bind_address, PORT))
    listener.listen()
    print("listening on", listener.getsockname())
    while True:
        conn, client_address = listener.accept()
        threading.Thread(target=handle, args=(conn, client_address), daemon=True).start()
```

**Three clients against the serial server (8085), then the threaded one (8086):**

```text
(.venv) $ scp serial_server.py threaded_server.py lab:Session2/
serial_server.py                                                                      100% 1052     2.4MB/s   00:00    
threaded_server.py                                                                    100% 1020     4.0MB/s   00:00    
(.venv) $ python3 three_clients.py 10.0.2.6 8085
first reply: 1.00 s
second reply: 2.00 s
third reply: 3.00 s
(.venv) $ python3 three_clients.py 10.0.2.6 8086
first reply: 1.00 s
second reply: 1.00 s
third reply: 1.00 s
```

![ex5-three-clients](screenshots/ex5-three-clients.png)

**`lost_update.py` as given (no lock), three runs:**

```text
(.venv) $ python3 lost_update.py
count: 719,902 of 800,000
(.venv) $ python3 lost_update.py
count: 791,516 of 800,000
(.venv) $ python3 lost_update.py
count: 800,000 of 800,000
```

![ex5-nolock](screenshots/ex5-nolock.png)

**`lost_update.py` with the lock:**

```python
# @starter lost_update.py
"""lost_update.py: two threads add to one shared count"""
import threading

ADDS_PER_THREAD = 400_000

count = 0
count_lock = threading.Lock()


def bump(value):
    return value + 1


def add_many():
    global count
    for _ in range(ADDS_PER_THREAD):
        with count_lock:
            count = bump(count)


threads = [threading.Thread(target=add_many) for _ in range(2)]
for thread in threads:
    thread.start()
for thread in threads:
    thread.join()
print(f"count: {count:,} of {2 * ADDS_PER_THREAD:,}")
```

```text
(.venv) $ python3 lost_update.py
count: 800,000 of 800,000
(.venv) $ python3 lost_update.py
count: 800,000 of 800,000
(.venv) $ python3 lost_update.py
count: 800,000 of 800,000
```

![ex5-lock](screenshots/ex5-lock.png)

1. The three clients.
   - **1a.** Serial server: **3.00 s**: each client waited for the ones before it.
   - **1b.** Threaded server: **1.00 s**: the three handlers slept at the same time.
2. The shared count, before the lock.
   - **2a.** `719,902 of 800,000`
   - **2b.** `791,516 of 800,000`
   - **2c.** `800,000 of 800,000`: a run can happen to lose nothing; the read–bump–write steps interleave only when a thread switch lands between them, so the loss is random, and that is what makes it dangerous. With the lock, all three runs print `800,000`.

---

## Choice Exercises (all three done; at least one required)

### Exercise 6: Datagrams Keep Their Boundaries

**`udp_receiver.py`:**

```python
"""udp_receiver.py: show that each datagram arrives whole, and a short read drops the rest"""
import socket
import sys

PORT = 8087

if len(sys.argv) != 2:
    sys.exit("usage: python3 udp_receiver.py BIND_ADDRESS")

with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
    receiver.bind((sys.argv[1], PORT))
    print("listening on", receiver.getsockname())
    for number in range(1, 6):
        data, sender = receiver.recvfrom(1024)
        print(f"recvfrom(1024) #{number}: {data!r} from {sender}")
    data, sender = receiver.recvfrom(4)
    print(f"recvfrom(4): {data!r} from {sender}")
    data, sender = receiver.recvfrom(1024)
    print(f"recvfrom(1024) after it: {data!r} from {sender}")
```

**`udp_sender.py`:**

```python
"""udp_sender.py: send seven datagrams to the peer's port 8087"""
import socket
import sys

PORT = 8087

if len(sys.argv) != 2:
    sys.exit("usage: python3 udp_sender.py PEER_ADDRESS")

messages = [f"datagram {n}".encode() for n in range(1, 6)] + [b"0123456789", b"after"]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
    for message in messages:
        sent = sender.sendto(message, (sys.argv[1], PORT))
        print(f"sent {sent} bytes: {message!r}")
```

```text
peer $ python3 udp_receiver.py 10.0.2.6
listening on ('10.0.2.6', 8087)
recvfrom(1024) #1: b'datagram 1' from ('10.0.2.15', 37396)
recvfrom(1024) #2: b'datagram 2' from ('10.0.2.15', 37396)
recvfrom(1024) #3: b'datagram 3' from ('10.0.2.15', 37396)
recvfrom(1024) #4: b'datagram 4' from ('10.0.2.15', 37396)
recvfrom(1024) #5: b'datagram 5' from ('10.0.2.15', 37396)
recvfrom(4): b'0123' from ('10.0.2.15', 37396)
recvfrom(1024) after it: b'after' from ('10.0.2.15', 37396)
```

```text
(.venv) $ scp udp_receiver.py lab:Session2/
udp_receiver.py                                                                       100%  713     1.6MB/s   00:00    
(.venv) $ python3 udp_sender.py 10.0.2.6
sent 10 bytes: b'datagram 1'
sent 10 bytes: b'datagram 2'
sent 10 bytes: b'datagram 3'
sent 10 bytes: b'datagram 4'
sent 10 bytes: b'datagram 5'
sent 10 bytes: b'0123456789'
sent 5 bytes: b'after'
```

![ex6](screenshots/ex6.png)

- **1a.** `recvfrom(4)` returned `b'0123'`.
- **1b.** The `recvfrom(1024)` after it returned `b'after'`: the rest of `0123456789` was discarded, not left waiting.

### Exercise 7: A Restart That Cannot Bind

```python
"""restart_server.py: accept one client, close first, and show TIME_WAIT blocking a restart"""
import socket
import sys

PORT = 8088

if len(sys.argv) not in (2, 3) or sys.argv[2:] not in ([], ["reuse"]):
    sys.exit("usage: python3 restart_server.py BIND_ADDRESS [reuse]")
bind_address = sys.argv[1]
reuse = len(sys.argv) == 3

with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
    if reuse:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((bind_address, PORT))
    print(f"bound {listener.getsockname()}" + (" with SO_REUSEADDR" if reuse else ""))
    listener.listen()
    conn, client_address = listener.accept()
    with conn:
        print("accepted", client_address)
        conn.sendall(b"bye\n")
    print("closed the connection first")
```

**The first close, `ss`, and the two restarts:**

```text
(.venv) $ scp restart_server.py lab:Session2/
restart_server.py                                                                     100%  806     2.6MB/s   00:00    
(.venv) $ nc 10.0.2.6 8088 < /dev/null
bye
```

```text
peer $ python3 restart_server.py 10.0.2.6
bound ('10.0.2.6', 8088)
accepted ('10.0.2.15', 35728)
closed the connection first
peer $ ss -tano state time-wait sport = :8088
Recv-Q         Send-Q                  Local Address:Port                   Peer Address:Port          Process         
0              0                            10.0.2.6:8088                      10.0.2.15:35728          timer:(timewait,59sec,0)
peer $ python3 restart_server.py 10.0.2.6
Traceback (most recent call last):
  File "/home/yasser/Session2/restart_server.py", line 15, in <module>
    listener.bind((bind_address, PORT))
OSError: [Errno 98] Address already in use
peer $ python3 restart_server.py 10.0.2.6 reuse
Traceback (most recent call last):
  File "/home/yasser/Session2/restart_server.py", line 15, in <module>
    listener.bind((bind_address, PORT))
OSError: [Errno 98] Address already in use
peer $ ^C
```

![ex7-restarts](screenshots/ex7-restarts.png)

**Once `TIME_WAIT` had cleared: `reuse` on every run:**

```text
(.venv) $ nc 10.0.2.6 8088 < /dev/null
bye
```

```text
peer $ ss -tano state time-wait sport = :8088
Recv-Q         Send-Q                   Local Address:Port                   Peer Address:Port         Process         
peer $ python3 restart_server.py 10.0.2.6 reuse
bound ('10.0.2.6', 8088) with SO_REUSEADDR
accepted ('10.0.2.15', 35370)
closed the connection first
peer $ python3 restart_server.py 10.0.2.6 reuse
bound ('10.0.2.6', 8088) with SO_REUSEADDR
^CTraceback (most recent call last):
  File "/home/yasser/Session2/restart_server.py", line 18, in <module>
    conn, client_address = listener.accept()
                           ^^^^^^^^^^^^^^^^^
  File "/usr/lib/python3.12/socket.py", line 295, in accept
    fd, addr = self._accept()
               ^^^^^^^^^^^^^^
KeyboardInterrupt

```

![ex7-reuse](screenshots/ex7-reuse.png)

- **1a.** `timer:(timewait,59sec,0)`.
- **2a.** `bound ('10.0.2.6', 8088) with SO_REUSEADDR`. When the first run did not set `SO_REUSEADDR`, even a restart that sets it failed with `Errno 98`; when every run set it, the restart bound at once.

### Exercise 8: One Selector Loop Serves Many Clients

```python
"""selector_server.py: serve every client from one thread with a selector loop"""
import selectors
import socket
import sys

PORT = 8089

if len(sys.argv) != 2:
    sys.exit("usage: python3 selector_server.py BIND_ADDRESS")

selector = selectors.DefaultSelector()
print("selector:", type(selector).__name__)

listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listener.bind((sys.argv[1], PORT))
listener.listen()
listener.setblocking(False)
selector.register(listener, selectors.EVENT_READ)
print("listening on", listener.getsockname())

try:
    while True:
        for key, _ in selector.select():
            sock = key.fileobj
            if sock is listener:
                conn, client_address = listener.accept()
                conn.setblocking(False)
                selector.register(conn, selectors.EVENT_READ)
                print("accepted", client_address)
                continue
            try:
                request = sock.recv(1024)
            except BlockingIOError:
                continue
            except ConnectionError:
                request = b""
            if request:
                sock.sendall(b"done: " + request)
            else:
                selector.unregister(sock)
                sock.close()
except KeyboardInterrupt:
    pass
finally:
    selector.close()
    listener.close()
```

**Clients (left), `selector_server.py` (middle) and `serial_server.py` (right):**

```text
(.venv) yasser@codespaces-46120a:~/cyberlabs/Module1-Network-Attacks-and-Defens
(.venv) $ scp selector_server.py lab:Session2/
selector_server.py                           100% 1406     3.6MB/s   00:00    
(.venv) $ python3 three_clients.py 10.0.2.6 8089
first reply: 0.00 s
second reply: 0.00 s
third reply: 0.00 s
(.venv) $ python3 three_clients.py 10.0.2.6 8085 --stall
one stalled client connected and sends nothing
first reply: no reply within 5 s
second reply: no reply within 5 s
third reply: no reply within 5 s
(.venv) $ python3 three_clients.py 10.0.2.6 8089 --stall
one stalled client connected and sends nothing
first reply: 0.00 s
second reply: 0.00 s
third reply: 0.00 s
```

```text
peer $ python3 selector_server.py 10.0.2.6
selector: EpollSelector
listening on ('10.0.2.6', 8089)
accepted ('10.0.2.15', 59924)
accepted ('10.0.2.15', 59934)
accepted ('10.0.2.15', 59946)
accepted ('10.0.2.15', 48292)
accepted ('10.0.2.15', 48302)
accepted ('10.0.2.15', 48312)
accepted ('10.0.2.15', 48322)
```

![ex8](screenshots/ex8.png)

- **1a.** **0** of three clients got a reply from `serial_server.py`: it was stuck in `recv` on the stalled client.
- **1b.** **3** of three got a reply from the selector server: the stalled socket was simply never ready, so the loop served the others.

---

## Exercise 9: An ICMP Echo Request over a Raw Socket

```python
# @starter icmp_echo.py
"""icmp_echo.py: send one ICMP echo request over a raw socket and read the reply"""
import socket
import struct
import sys

IDENTIFIER = 0x1234
SEQUENCE = 1
PAYLOAD = b"hello"


def checksum(data):
    """The Internet checksum (RFC 1071), as in Module 1 Session 1."""
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build_request():
    # Type 8 (echo request), code 0, and checksum 0 until it is computed.
    header = struct.pack("!BBHHH", 8, 0, 0, IDENTIFIER, SEQUENCE)
    request_checksum = checksum(header + PAYLOAD)
    header = struct.pack("!BBHHH", 8, 0, request_checksum, IDENTIFIER, SEQUENCE)
    return header + PAYLOAD


if len(sys.argv) != 2:
    sys.exit("usage: sudo python3 icmp_echo.py PEER_ADDRESS")
peer_address = sys.argv[1]

request = build_request()
print("request:", request.hex(" "))

with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as raw_socket:
    raw_socket.settimeout(2.0)
    print("sent", raw_socket.sendto(request, (peer_address, 0)), "bytes")
    while True:
        reply, (source_address, _) = raw_socket.recvfrom(65535)
        # The reply starts with its IPv4 header. IHL counts 4-byte words.
        header_length = (reply[0] & 0x0F) * 4
        icmp = reply[header_length:]
        reply_type, code, _, identifier, sequence = struct.unpack("!BBHHH", icmp[:8])
        if (source_address == peer_address and reply_type == 0
                and identifier == IDENTIFIER and sequence == SEQUENCE):
            break

print("reply from", source_address, "is", len(reply), "bytes")
print("IPv4 header:", header_length, "bytes, so ICMP starts at offset", header_length)
print("ICMP type", reply_type, "code", code, "identifier", hex(identifier), "sequence", sequence)
print("ICMP checksum verifies:", checksum(icmp) == 0)
print("data:", icmp[8:])
```

```text
(.venv) $ python3 icmp_echo.py 10.0.2.6
request: 08 00 a1 f8 12 34 00 01 68 65 6c 6c 6f
Traceback (most recent call last):
  File "/home/yasser/cyberlabs/Module1-Network-Attacks-and-Defense/Session2/icmp_echo.py", line 37, in <module>
    with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP) as raw_socket:
         ~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "/usr/local/python/current/lib/python3.14/socket.py", line 236, in __init__
    _socket.socket.__init__(self, family, type, proto, fileno)
    ~~~~~~~~~~~~~~~~~~~~~~~^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
PermissionError: [Errno 1] Operation not permitted
(.venv) $ sudo python3 icmp_echo.py 10.0.2.6
request: 08 00 a1 f8 12 34 00 01 68 65 6c 6c 6f
sent 13 bytes
reply from 10.0.2.6 is 33 bytes
IPv4 header: 20 bytes, so ICMP starts at offset 20
ICMP type 0 code 0 identifier 0x1234 sequence 1
ICMP checksum verifies: True
data: b'hello'
```

![ex9](screenshots/ex9.png)

1. Without `sudo`.
   - **1a.** `PermissionError: [Errno 1] Operation not permitted`
2. With `sudo`.
   - **2a.** **33** bytes.
   - **2b.** Offset **20**: the IHL was 5, so the IPv4 header was 20 bytes.

---

## CTF Challenge 1: A Stream That Arrives in Pieces

**`ctf_service.py`** is the guide's service, saved as given.

```python
"""solve1.py: read the CTF service's type-length-body records, whatever pieces they arrive in"""
import socket
import struct

ADDRESS = ("127.0.0.1", 9000)
FLAG_RECORD = 0x46


def recv_exact(sock, count):
    """Return exactly count bytes; b"" only when the peer closed before the first byte."""
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if chunk == b"":
            if data == b"":
                return b""
            raise ConnectionError("the service closed in the middle of a record")
        data += chunk
    return data


flag = None
with socket.create_connection(ADDRESS) as sock:
    number = 0
    while True:
        header = recv_exact(sock, 3)
        if header == b"":
            print("the service closed the connection between two records")
            break
        record_type, length = struct.unpack("!BH", header)
        body = recv_exact(sock, length)
        number += 1
        print(f"record {number}: type 0x{record_type:02x}, length {length}")
        if record_type == FLAG_RECORD:
            flag = body.decode()

print("flag:", flag)
```

**One `recv`, then the solver (left), with the service running (right):**

```text
(.venv) $ python3 -c "import socket; s = socket.create_connection(('127.0.0.1', 9000)); print(s.recv(1024))"
b'N\x00:reco'
(.venv) $ python3 solve1.py
record 1: type 0x4e, length 58
record 2: type 0x4e, length 21
record 3: type 0x4e, length 315
record 4: type 0x46, length 22
record 5: type 0x4e, length 14
the service closed the connection between two records
flag: FLAG{fr4m3_th3_str34m}
```

```text
(.venv) $ python3 ctf_service.py
CTF service listening on ('127.0.0.1', 9000)
serving ('127.0.0.1', 40156)
('127.0.0.1', 40156) left early
serving ('127.0.0.1', 40160)
```

![ctf](screenshots/ctf.png)

**Flag:** `FLAG{fr4m3_th3_str34m}`

**Approach:** read exactly 3 header bytes (`!BH`: type and big-endian length), then exactly that many body bytes, looping on `recv` until each count is met, record after record until the service closes between two records; print the body of the record whose type is `0x46`, ignoring the two flag-shaped decoys in type `0x4e` records.

---

## Anything that failed

- In the first run, two steps were scripted wrong: the loopback test (the server pane was closed before the client connected) and the third step of Exercise 7 (the client connected before the server was listening). Both were rerun; the output above is from the reruns.
- One run of the lock-free `lost_update.py` lost no updates (`800,000`), as can happen by chance.

## AI Assistance

- **Tool:** Claude (Anthropic), via Claude Code.
- **What it did:** set up the lab environment, assisted through code implementations, and drafted the answers.
- **What I did myself:** prompting, implementation, running the code, and taking screenshots from outputs.
