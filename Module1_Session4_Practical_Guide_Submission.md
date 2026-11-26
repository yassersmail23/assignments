# Module 1 · Session 4 — Practical Guide Submission

## Reading Traffic: Wireshark and tcpdump

**Name:** Yasser Mohamed Ismail

**Date:** 26 November 2026

> **Run environment.** Every run below was made as the user `yasser` in a GitHub Codespace (Ubuntu 24.04, Docker 29, tcpdump, Wireshark and tshark from Ubuntu's packages) standing in for the Kali VM, in `~/cyberlabs/Module1-Network-Attacks-and-Defense/Session4`. The lab is the guide's own `lab/compose.yaml` (bridge `lab0`, `10.10.3.0/24`, target `10.10.3.10`). `eth0` is the codespace's internet interface, standing in for Kali's. Wireshark ran on a virtual X display, and its screenshots are of that display. Prompts are shortened to `$`. Ubuntu's libpcap prints a harmless `libibverbs: Warning: couldn't open config directory` line before some tcpdump output; Kali does not. See **AI Assistance** at the end.

---

## Setup

**Stopping the Session 3 lab:**

```text
$ cd ~/cyberlabs/Module1-Network-Attacks-and-Defense/Session3/lab
$ docker compose down 2>&1 | tail -4
 Container m1s3-target-1 Removing 
 Container m1s3-target-1 Removed 
 Network m1s3_lab Removing 
 Network m1s3_lab Removed 
$ cd ~/cyberlabs/Module1-Network-Attacks-and-Defense/Session4
```

**`lab/compose.yaml`:**

```yaml
# @infra compose.yaml
# @expect from lab/: "docker compose up -d" starts netlab-target-1, the bridge lab0 holds 10.10.3.1/24, and the target 10.10.3.10 answers ping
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
 Network netlab_lab Creating 
 Network netlab_lab Creating 
 Network netlab_lab Created 
 Network netlab_lab Created 
 Container netlab-target-1 Creating 
 Container netlab-target-1 Created 
 Container netlab-target-1 Starting 
 Container netlab-target-1 Started 
$ docker compose ps
NAME              IMAGE         COMMAND            SERVICE   CREATED                  STATUS                  PORTS
netlab-target-1   alpine:3.24   "sleep infinity"   target    Less than a second ago   Up Less than a second   
$ ip -br -4 addr show lab0
lab0             UP             10.10.3.1/24 
$ ping -c 2 10.10.3.10
PING 10.10.3.10 (10.10.3.10) 56(84) bytes of data.
64 bytes from 10.10.3.10: icmp_seq=1 ttl=64 time=0.085 ms
64 bytes from 10.10.3.10: icmp_seq=2 ttl=64 time=0.042 ms

--- 10.10.3.10 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1023ms
rtt min/avg/max/mdev = 0.042/0.063/0.085/0.021 ms
$ cd ..
```

**The reference frame's capture file** (the hash is the guide's):

```text
$ python3 make_ref_pcap.py
wrote ref.pcap: 99 bytes, one 59-byte frame
$ sha256sum ref.pcap
62d7fd15c9c3bf94504f6e0172237f0c2ddbba60ebbc3ecd2b6c8f06d139b39b  ref.pcap
```

**`converse.sh`** is the guide's script, saved as given.

---

## Exercise 1: Find the Capture Point and the Privilege It Needs

**Step 1:**

```text
$ tcpdump -D
libibverbs: Warning: couldn't open config directory '/etc/libibverbs.d'.
1.eth0 [Up, Running, Connected]
2.enP42023s1 [Up, Running, Connected]
3.lab0 [Up, Running, Connected]
4.vethee72fdf [Up, Running, Connected]
5.any (Pseudo-device that captures on all interfaces) [Up, Running]
6.lo [Up, Running, Loopback]
7.docker0 [Up, Disconnected]
8.bluetooth-monitor (Bluetooth Linux Monitor) [Wireless]
9.nflog (Linux netfilter log (NFLOG) interface) [none]
10.nfqueue (Linux netfilter queue (NFQUEUE) interface) [none]
11.dbus-system (D-Bus system bus) [none]
12.dbus-session (D-Bus session bus) [none]
$ tcpdump -i lab0 -n -c 1
libibverbs: Warning: couldn't open config directory '/etc/libibverbs.d'.
tcpdump: lab0: You don't have permission to perform this capture on that device
(socket: Operation not permitted)
```

**Step 2:**

```text
$ ls -l /usr/bin/dumpcap
-rwxr-xr-- 1 root wireshark 229112 Apr 16  2024 /usr/bin/dumpcap
$ getcap /usr/bin/dumpcap
/usr/bin/dumpcap cap_net_admin,cap_net_raw=eip
$ id -nG
yasser wireshark docker
```

**Step 3: two captures at once (right) while the conversation runs (left):**

```text
$ dumpcap -i lab0 -a duration:30 -w point_lab0.pcapng & dumpcap -i eth0 -a duration:30 -w point_eth0.pcapng
[1] 61244
Capturing on 'lab0'
Capturing on 'eth0'
File: point_eth0.pcapng
File: point_lab0.pcapng
Packets captured: 13
Packets received/dropped on interface 'lab0': 13/0 (pcap:0/dumpcap:0/flushed:0/ps_ifdrop:0) (100.0%)
Packets captured: 349
Packets received/dropped on interface 'eth0': 349/0 (pcap:0/dumpcap:0/flushed:0/ps_ifdrop:0) (100.0%)
[1]+  Done                    dumpcap -i lab0 -a duration:30 -w point_lab0.pcapng
```

![ex1-step3](screenshots/ex1-step3.png)

**Reading both files** (the `eth0` file holds the codespace's own internet traffic, 349 packets, so it is counted rather than printed in full):

```text
$ tcpdump -n -r point_lab0.pcapng
reading from file point_lab0.pcapng, link-type EN10MB (Ethernet), snapshot length 262144
00:16:45.127743 IP 10.10.3.1.39438 > 10.10.3.10.12345: Flags [S], seq 2030567233, win 64240, options [mss 1460,sackOK,TS val 328970393 ecr 0,nop,wscale 7], length 0
00:16:45.127779 IP 10.10.3.10.12345 > 10.10.3.1.39438: Flags [S.], seq 4103234920, ack 2030567234, win 65160, options [mss 1460,sackOK,TS val 177488016 ecr 328970393,nop,wscale 7], length 0
00:16:45.127792 IP 10.10.3.1.39438 > 10.10.3.10.12345: Flags [.], ack 1, win 502, options [nop,nop,TS val 328970393 ecr 177488016], length 0
00:16:45.127863 IP 10.10.3.1.39438 > 10.10.3.10.12345: Flags [P.], seq 1:14, ack 1, win 502, options [nop,nop,TS val 328970393 ecr 177488016], length 13
00:16:45.127875 IP 10.10.3.10.12345 > 10.10.3.1.39438: Flags [.], ack 14, win 509, options [nop,nop,TS val 177488016 ecr 328970393], length 0
00:16:46.128118 IP 10.10.3.1.39438 > 10.10.3.10.12345: Flags [P.], seq 14:34, ack 1, win 502, options [nop,nop,TS val 328971393 ecr 177488016], length 20
00:16:46.128174 IP 10.10.3.10.12345 > 10.10.3.1.39438: Flags [.], ack 34, win 509, options [nop,nop,TS val 177489016 ecr 328971393], length 0
00:16:46.128309 IP 10.10.3.10.12345 > 10.10.3.1.39438: Flags [P.], seq 1:4, ack 34, win 509, options [nop,nop,TS val 177489017 ecr 328971393], length 3
00:16:46.128315 IP 10.10.3.1.39438 > 10.10.3.10.12345: Flags [.], ack 4, win 502, options [nop,nop,TS val 328971394 ecr 177489017], length 0
00:16:46.128435 IP 10.10.3.10.12345 > 10.10.3.1.39438: Flags [F.], seq 4, ack 34, win 509, options [nop,nop,TS val 177489017 ecr 328971394], length 0
00:16:46.169306 IP 10.10.3.1.39438 > 10.10.3.10.12345: Flags [.], ack 5, win 502, options [nop,nop,TS val 328971435 ecr 177489017], length 0
00:16:47.128313 IP 10.10.3.1.39438 > 10.10.3.10.12345: Flags [F.], seq 34, ack 5, win 502, options [nop,nop,TS val 328972394 ecr 177489017], length 0
00:16:47.128344 IP 10.10.3.10.12345 > 10.10.3.1.39438: Flags [.], ack 35, win 509, options [nop,nop,TS val 177490017 ecr 328972394], length 0
$ tcpdump -n -r point_eth0.pcapng | wc -l
reading from file point_eth0.pcapng, link-type EN10MB (Ethernet), snapshot length 262144
349
$ tcpdump -n -r point_eth0.pcapng 'port 12345' | wc -l
reading from file point_eth0.pcapng, link-type EN10MB (Ethernet), snapshot length 262144
0
$ tcpdump -n -r point_eth0.pcapng | head -5
reading from file point_eth0.pcapng, link-type EN10MB (Ethernet), snapshot length 262144
00:16:41.622101 IP 10.0.10.152.51684 > 20.209.77.197.443: Flags [P.], seq 2202034300:2202034796, ack 2690930749, win 635, options [nop,nop,TS val 1926652963 ecr 803603684], length 496
00:16:41.624395 IP 20.209.77.197.443 > 10.0.10.152.51684: Flags [P.], seq 1:429, ack 496, win 16384, options [nop,nop,TS val 803604688 ecr 1926652963], length 428
00:16:41.624395 IP 20.209.77.197.443 > 10.0.10.152.51684: Flags [P.], seq 429:456, ack 496, win 16384, options [nop,nop,TS val 803604688 ecr 1926652963], length 27
00:16:41.624432 IP 10.0.10.152.51684 > 20.209.77.197.443: Flags [.], ack 429, win 635, options [nop,nop,TS val 1926652966 ecr 803604688], length 0
00:16:41.624439 IP 10.0.10.152.51684 > 20.209.77.197.443: Flags [.], ack 456, win 635, options [nop,nop,TS val 1926652966 ecr 803604688], length 0
tcpdump: Unable to write output: Broken pipe
```

1. The capture without privilege.
   - **1a.** `tcpdump: lab0: You don't have permission to perform this capture on that device` (Ubuntu's libpcap printed its `libibverbs` warning first).
2. The `dumpcap` program file.
   - **2a.** The group **`wireshark`** (owner `root`).
   - **2b.** The group holds **read and execute** (`r-x`); all other users hold **no permissions** (`---`). With the file capabilities `cap_net_admin,cap_net_raw=eip`, any member of `wireshark` (which `yasser` is) captures without root, and nobody else can even run it.
3. The two capture points.
   - **3a.** **13** packets on `lab0`: the whole conversation.
   - **3b.** **0** of the packets on `eth0` belong to the conversation: it never crossed that interface.

---

## Exercise 2: Capture the Conversation With tcpdump and Read It Back

**The capture (right) while the conversation runs (left):**

```text
$ sudo tcpdump -i lab0 -n -w conv.pcaplibibverbs: Warning: couldn't open config directory '/etc/libibverbs.d'.
tcpdump: listening on lab0, link-type EN10MB (Ethernet), snapshot length 262144 bytes
^C13 packets captured
13 packets received by filter
0 packets dropped by kernel
```

![ex2-capture](screenshots/ex2-capture.png)

**Reading the file back:**

```text
$ ls -l conv.pcap
-rw-r--r-- 1 tcpdump tcpdump 1142 Nov 26 00:17 conv.pcap
$ tcpdump -n -r conv.pcap
reading from file conv.pcap, link-type EN10MB (Ethernet), snapshot length 262144
00:17:38.917166 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [S], seq 503616293, win 64240, options [mss 1460,sackOK,TS val 329024182 ecr 0,nop,wscale 7], length 0
00:17:38.917200 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [S.], seq 3244877278, ack 503616294, win 65160, options [mss 1460,sackOK,TS val 177541805 ecr 329024182,nop,wscale 7], length 0
00:17:38.917214 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [.], ack 1, win 502, options [nop,nop,TS val 329024182 ecr 177541805], length 0
00:17:38.917294 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [P.], seq 1:14, ack 1, win 502, options [nop,nop,TS val 329024183 ecr 177541805], length 13
00:17:38.917309 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [.], ack 14, win 509, options [nop,nop,TS val 177541806 ecr 329024183], length 0
00:17:39.917667 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [P.], seq 14:34, ack 1, win 502, options [nop,nop,TS val 329025183 ecr 177541806], length 20
00:17:39.917719 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [.], ack 34, win 509, options [nop,nop,TS val 177542806 ecr 329025183], length 0
00:17:39.917822 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [P.], seq 1:4, ack 34, win 509, options [nop,nop,TS val 177542806 ecr 329025183], length 3
00:17:39.917828 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [.], ack 4, win 502, options [nop,nop,TS val 329025183 ecr 177542806], length 0
00:17:39.917941 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [F.], seq 4, ack 34, win 509, options [nop,nop,TS val 177542806 ecr 329025183], length 0
00:17:39.958442 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [.], ack 5, win 502, options [nop,nop,TS val 329025224 ecr 177542806], length 0
00:17:40.917833 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [F.], seq 34, ack 5, win 502, options [nop,nop,TS val 329026183 ecr 177542806], length 0
00:17:40.917861 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [.], ack 35, win 509, options [nop,nop,TS val 177543806 ecr 329026183], length 0
$ tcpdump -n -S -r conv.pcap
reading from file conv.pcap, link-type EN10MB (Ethernet), snapshot length 262144
00:17:38.917166 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [S], seq 503616293, win 64240, options [mss 1460,sackOK,TS val 329024182 ecr 0,nop,wscale 7], length 0
00:17:38.917200 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [S.], seq 3244877278, ack 503616294, win 65160, options [mss 1460,sackOK,TS val 177541805 ecr 329024182,nop,wscale 7], length 0
00:17:38.917214 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [.], ack 3244877279, win 502, options [nop,nop,TS val 329024182 ecr 177541805], length 0
00:17:38.917294 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [P.], seq 503616294:503616307, ack 3244877279, win 502, options [nop,nop,TS val 329024183 ecr 177541805], length 13
00:17:38.917309 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [.], ack 503616307, win 509, options [nop,nop,TS val 177541806 ecr 329024183], length 0
00:17:39.917667 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [P.], seq 503616307:503616327, ack 3244877279, win 502, options [nop,nop,TS val 329025183 ecr 177541806], length 20
00:17:39.917719 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [.], ack 503616327, win 509, options [nop,nop,TS val 177542806 ecr 329025183], length 0
00:17:39.917822 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [P.], seq 3244877279:3244877282, ack 503616327, win 509, options [nop,nop,TS val 177542806 ecr 329025183], length 3
00:17:39.917828 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [.], ack 3244877282, win 502, options [nop,nop,TS val 329025183 ecr 177542806], length 0
00:17:39.917941 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [F.], seq 3244877282, ack 503616327, win 509, options [nop,nop,TS val 177542806 ecr 329025183], length 0
00:17:39.958442 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [.], ack 3244877283, win 502, options [nop,nop,TS val 329025224 ecr 177542806], length 0
00:17:40.917833 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [F.], seq 503616327, ack 3244877283, win 502, options [nop,nop,TS val 329026183 ecr 177542806], length 0
00:17:40.917861 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [.], ack 503616328, win 509, options [nop,nop,TS val 177543806 ecr 329026183], length 0
```

**The reference frame, as a line, with `-X` and with `-XX`:**

```text
$ tcpdump -n -r ref.pcap
reading from file ref.pcap, link-type EN10MB (Ethernet), snapshot length 65535
00:00:00.000000 IP 10.0.0.4.50000 > 10.0.2.5.80: Flags [P.], seq 1715004:1715009, ack 15070887, win 65535, length 5: HTTP
$ tcpdump -n -X -r ref.pcap
reading from file ref.pcap, link-type EN10MB (Ethernet), snapshot length 65535
00:00:00.000000 IP 10.0.0.4.50000 > 10.0.2.5.80: Flags [P.], seq 1715004:1715009, ack 15070887, win 65535, length 5: HTTP
        0x0000:  4500 002d 1c46 4000 4006 087d 0a00 0004  E..-.F@.@..}....
        0x0010:  0a00 0205 c350 0050 001a 2b3c 00e5 f6a7  .....P.P..+<....
        0x0020:  5018 ffff 6f69 0000 6865 6c6c 6f         P...oi..hello
$ tcpdump -n -XX -r ref.pcap
reading from file ref.pcap, link-type EN10MB (Ethernet), snapshot length 65535
00:00:00.000000 IP 10.0.0.4.50000 > 10.0.2.5.80: Flags [P.], seq 1715004:1715009, ack 15070887, win 65535, length 5: HTTP
        0x0000:  0800 27ab cdef 0800 2712 3456 0800 4500  ..'.....'.4V..E.
        0x0010:  002d 1c46 4000 4006 087d 0a00 0004 0a00  .-.F@.@..}......
        0x0020:  0205 c350 0050 001a 2b3c 00e5 f6a7 5018  ...P.P..+<....P.
        0x0030:  ffff 6f69 0000 6865 6c6c 6f              ..oi..hello
```

1. The capture.
   - **1a.** **13** packets.
   - **1b.** The user **`tcpdump`**: tcpdump opens the device as root, then drops its privileges to the `tcpdump` user before it writes the file.
2. The password segment, relative sequence numbers.
   - **2a.** `[P.]` (PSH and ACK).
   - **2b.** `seq 14:34`.
   - **2c.** `length 20`.
   - **2d.** TCP numbers every byte it sends, so a segment covers one sequence number per payload byte: 34 − 14 = 20 bytes, `password=OnTheWire4\n`.
3. The same segment with `-S`.
   - **3a.** `seq 503616307:503616327` (absolute numbers are random per connection).
4. The reference frame.
   - **4a.** With `-X` the row holding `hello` starts at **`0x0020`**.
   - **4b.** With `-XX` it starts at **`0x0030`**: the 14-byte Ethernet header pushes everything 14 bytes later.

---

## Exercise 3: Filter Before the Copy With BPF

**Step 1:**

```text
$ tcpdump -n -r conv.pcap 'src port 12345'
reading from file conv.pcap, link-type EN10MB (Ethernet), snapshot length 262144
00:17:38.917200 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [S.], seq 3244877278, ack 503616294, win 65160, options [mss 1460,sackOK,TS val 177541805 ecr 329024182,nop,wscale 7], length 0
00:17:38.917309 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [.], ack 14, win 509, options [nop,nop,TS val 177541806 ecr 329024183], length 0
00:17:39.917719 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [.], ack 34, win 509, options [nop,nop,TS val 177542806 ecr 329025183], length 0
00:17:39.917822 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [P.], seq 1:4, ack 34, win 509, options [nop,nop,TS val 177542806 ecr 329025183], length 3
00:17:39.917941 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [F.], seq 4, ack 34, win 509, options [nop,nop,TS val 177542806 ecr 329025183], length 0
00:17:40.917861 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [.], ack 35, win 509, options [nop,nop,TS val 177543806 ecr 329026183], length 0
$ tcpdump -n -r conv.pcap 'src port 12345' | wc -l
reading from file conv.pcap, link-type EN10MB (Ethernet), snapshot length 262144
6
$ tcpdump -n -r conv.pcap 'tcp[13] & 1 != 0'
reading from file conv.pcap, link-type EN10MB (Ethernet), snapshot length 262144
00:17:39.917941 IP 10.10.3.10.12345 > 10.10.3.1.38142: Flags [F.], seq 3244877282, ack 503616327, win 509, options [nop,nop,TS val 177542806 ecr 329025183], length 0
00:17:40.917833 IP 10.10.3.1.38142 > 10.10.3.10.12345: Flags [F.], seq 1, ack 1, win 502, options [nop,nop,TS val 329026183 ecr 177542806], length 0
```

**Step 2:**

```text
$ tcpdump -d 'ip[8] = 64'
Warning: assuming Ethernet
(000) ldh      [12]
(001) jeq      #0x800           jt 2    jf 5
(002) ldb      [22]
(003) jeq      #0x40            jt 4    jf 5
(004) ret      #262144
(005) ret      #0
$ tcpdump -d 'tcp[13] & 1 != 0'
Warning: assuming Ethernet
(000) ldh      [12]
(001) jeq      #0x800           jt 2    jf 10
(002) ldb      [23]
(003) jeq      #0x6             jt 4    jf 10
(004) ldh      [20]
(005) jset     #0x1fff          jt 10   jf 6
(006) ldxb     4*([14]&0xf)
(007) ldb      [x + 27]
(008) jset     #0x1             jt 9    jf 10
(009) ret      #262144
(010) ret      #0
```

**Step 3: the conversation (left) and the two captures plus `ping` (right):**

```text
$ dumpcap -q -i lab0 -a duration:30 -w all.pcapng & dumpcap -q -i lab0 -f 'tcp port 12345' -a duration:30 -w kept.pcapng &
[1] 63932
[2] 63933
$ Capturing on 'lab0'
Capturing on 'lab0'
File: kept.pcapng
File: all.pcapng
ping -c 4 10.10.3.10
PING 10.10.3.10 (10.10.3.10) 56(84) bytes of data.
64 bytes from 10.10.3.10: icmp_seq=1 ttl=64 time=0.059 ms
64 bytes from 10.10.3.10: icmp_seq=2 ttl=64 time=0.048 ms
64 bytes from 10.10.3.10: icmp_seq=3 ttl=64 time=0.050 ms
64 bytes from 10.10.3.10: icmp_seq=4 ttl=64 time=0.056 ms

--- 10.10.3.10 ping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 3068ms
rtt min/avg/max/mdev = 0.048/0.053/0.059/0.004 ms
Packets captured: 13120a:~/cyberlabs/Module1-Network-Attacks-and-Defense/Session4$ 
Packets received/dropped on interface 'lab0': 13/0 (pcap:0/dumpcap:0/flushed:0/ps_ifdrop:0) (100.0%)
Packets captured: 21
Packets received/dropped on interface 'lab0': 21/0 (pcap:0/dumpcap:0/flushed:0/ps_ifdrop:0) (100.0%)
wait
```

![ex3-step3](screenshots/ex3-step3.png)

```text
$ capinfos -c all.pcapng kept.pcapng
File name:           all.pcapng
Number of packets:   21

File name:           kept.pcapng
Number of packets:   13
$ tcpdump -n -r all.pcapng 'not tcp'
reading from file all.pcapng, link-type EN10MB (Ethernet), snapshot length 262144
00:18:14.921085 IP 10.10.3.1 > 10.10.3.10: ICMP echo request, id 16, seq 1, length 64
00:18:14.921115 IP 10.10.3.10 > 10.10.3.1: ICMP echo reply, id 16, seq 1, length 64
00:18:15.941319 IP 10.10.3.1 > 10.10.3.10: ICMP echo request, id 16, seq 2, length 64
00:18:15.941343 IP 10.10.3.10 > 10.10.3.1: ICMP echo reply, id 16, seq 2, length 64
00:18:16.965331 IP 10.10.3.1 > 10.10.3.10: ICMP echo request, id 16, seq 3, length 64
00:18:16.965360 IP 10.10.3.10 > 10.10.3.1: ICMP echo reply, id 16, seq 3, length 64
00:18:17.989419 IP 10.10.3.1 > 10.10.3.10: ICMP echo request, id 16, seq 4, length 64
00:18:17.989447 IP 10.10.3.10 > 10.10.3.1: ICMP echo reply, id 16, seq 4, length 64
```

1. The saved conversation.
   - **1a.** **6** packets.
   - **1b.** `[F.]` (FIN and ACK).
2. The compiled programs.
   - **2a.** `(002) ldb [22]`: offset 22 = 14 bytes of Ethernet + 8, the TTL byte.
   - **2b.** `(007) ldb [x + 27]`.
   - **2c.** The TCP header starts after an IPv4 header whose length varies (IHL), so the program first loads that length into the register `x` (`(006) ldxb 4*([14]&0xf)`) and indexes from it; the TTL sits at a fixed place inside the fixed part of the IPv4 header.
   - **2d.** `ret #262144`: keep up to 262144 bytes, the whole packet (0 drops it).
3. The two live captures.
   - **3a.** **21** packets unfiltered: the 13 of the conversation and the 8 of the pings.
   - **3b.** **13** packets filtered.

---

## Exercise 4: Dissect a Frame and Follow a Stream in Wireshark

**The reference frame in Wireshark, with its tree expanded:**

![ex4-ref-wireshark](screenshots/ex4-ref-wireshark.png)

**The Follow TCP Stream window over the main window:**

![ex4-follow-stream](screenshots/ex4-follow-stream.png)

**The same fields read with tshark, to confirm the values:**

```text
$ tshark -n -r ref.pcap -T fields -e ip.id -e ip.checksum -e ip.checksum.status -e frame.protocols
0x1c46  0x087d  2       eth:ethertype:ip:tcp
$ tshark -n -r ref.pcap -V -O ip | sed -n '/Internet Protocol/,$p'
Internet Protocol Version 4, Src: 10.0.0.4, Dst: 10.0.2.5
    0100 .... = Version: 4
    .... 0101 = Header Length: 20 bytes (5)
    Differentiated Services Field: 0x00 (DSCP: CS0, ECN: Not-ECT)
        0000 00.. = Differentiated Services Codepoint: Default (0)
        .... ..00 = Explicit Congestion Notification: Not ECN-Capable Transport (0)
    Total Length: 45
    Identification: 0x1c46 (7238)
    010. .... = Flags: 0x2, Don't fragment
        0... .... = Reserved bit: Not set
        .1.. .... = Don't fragment: Set
        ..0. .... = More fragments: Not set
    ...0 0000 0000 0000 = Fragment Offset: 0
    Time to Live: 64
    Protocol: TCP (6)
    Header Checksum: 0x087d [validation disabled]
    [Header checksum status: Unverified]
    Source Address: 10.0.0.4
    Destination Address: 10.0.2.5
Transmission Control Protocol, Src Port: 50000, Dst Port: 80, Seq: 1, Ack: 1, Len: 5

$ tshark -n -r conv.pcap -Y 'tcp.len == 20' -T fields -e frame.number -e tcp.stream
6       0
$ tshark -n -r conv.pcap -q -z follow,tcp,ascii,0

===================================================================
Follow: tcp,ascii
Filter: tcp.stream eq 0
Node 0: 10.10.3.1:38142
Node 1: 10.10.3.10:12345
13
user=student

20
password=OnTheWire4

        3
ok

===================================================================
```

1. The Identification field.
   - **1a.** `ip.id`.
   - **1b.** **2** bytes: `1c 46`.
2. The rest of the tree.
   - **2a.** `[validation disabled]` (the value is `0x087d`; Wireshark does not check IPv4 checksums by default, and shows the status as Unverified).
   - **2b.** `eth:ethertype:ip:tcp`.
3. Follow TCP Stream.
   - **3a.** `2 client pkt(s), 1 server pkt(s), 1 turn(s).`
   - **3b.** `tcp.stream eq 0`.

---

## Exercise 5: Narrow the Capture With Display Filters

```text
$ tshark -n -r conv.pcap -Y 'ip.src == 10.10.3.10'
    2   0.000034   10.10.3.10 → 10.10.3.1    TCP 74 12345 → 38142 [SYN, ACK] Seq=0 Ack=1 Win=65160 Len=0 MSS=1460 SACK_PERM TSval=177541805 TSecr=329024182 WS=128
    5   0.000143   10.10.3.10 → 10.10.3.1    TCP 66 12345 → 38142 [ACK] Seq=1 Ack=14 Win=65152 Len=0 TSval=177541806 TSecr=329024183
    7   1.000553   10.10.3.10 → 10.10.3.1    TCP 66 12345 → 38142 [ACK] Seq=1 Ack=34 Win=65152 Len=0 TSval=177542806 TSecr=329025183
    8   1.000656   10.10.3.10 → 10.10.3.1    TCP 69 12345 → 38142 [PSH, ACK] Seq=1 Ack=34 Win=65152 Len=3 TSval=177542806 TSecr=329025183
   10   1.000775   10.10.3.10 → 10.10.3.1    TCP 66 12345 → 38142 [FIN, ACK] Seq=4 Ack=34 Win=65152 Len=0 TSval=177542806 TSecr=329025183
   13   2.000695   10.10.3.10 → 10.10.3.1    TCP 66 12345 → 38142 [ACK] Seq=5 Ack=35 Win=65152 Len=0 TSval=177543806 TSecr=329026183
$ tshark -n -r conv.pcap -Y 'ip.src == 10.10.3.10 && tcp.len > 0'
    8   1.000656   10.10.3.10 → 10.10.3.1    TCP 69 12345 → 38142 [PSH, ACK] Seq=1 Ack=34 Win=65152 Len=3 TSval=177542806 TSecr=329025183
$ tshark -n -r conv.pcap -Y 'ip.src == 10.10.3.10 && tcp.len > 0 && tcp.payload contains "ok"'
    8   1.000656   10.10.3.10 → 10.10.3.1    TCP 69 12345 → 38142 [PSH, ACK] Seq=1 Ack=34 Win=65152 Len=3 TSval=177542806 TSecr=329025183
```

**The second filter in Wireshark, with the status bar:**

![ex5-wireshark-filter](screenshots/ex5-wireshark-filter.png)

**The two languages mixed up:**

```text
$ tshark -n -r conv.pcap -Y 'host 10.10.3.10'
tshark: "10.10.3.10" was unexpected in this context.
    host 10.10.3.10
         ^~~~~~~~~~
  Note: That read filter code looks like a valid capture filter;
        maybe you mixed them up?
$ tcpdump -n -r conv.pcap 'ip.addr == 10.10.3.10'
reading from file conv.pcap, link-type EN10MB (Ethernet), snapshot length 262144
tcpdump: can't parse filter expression: syntax error
```

1. The narrowing in tshark.
   - **1a.** **6** packets.
   - **1b.** Packet **8**.
   - **1c.** `Len=3` (`ok\n`).
   - **1d.** `contains "ok"` matches those two bytes anywhere in any payload, from either side: a client sending a word like `token` or `book`, or binary data that happens to hold `6f 6b`, would match too. The first two tests pin it to the target's packets that carry data.
2. The two languages mixed up.
   - **2a.** `tshark: "10.10.3.10" was unexpected in this context.`
   - **2b.** `tcpdump: can't parse filter expression: syntax error`

---

## Exercise 6: Extract Fields With tshark and Rebuild the Conversation

**Step 1:**

```text
$ tshark -n -r conv.pcap -Y 'tcp.len > 0' -T fields -e frame.number -e ip.src -e tcp.len -e tcp.payload
4       10.10.3.1       13      757365723d73747564656e740a
6       10.10.3.1       20      70617373776f72643d4f6e54686557697265340a
8       10.10.3.10      3       6f6b0a
$ tshark -n -r conv.pcap -Y 'tcp.len > 0' -T fields -e tcp.payload | xxd -r -p
user=student
password=OnTheWire4
ok
```

**Step 2:**

```python
# @starter rebuild_conversation.py
"""rebuild_conversation.py: rebuild what each side of each TCP conversation sent, from tshark's fields"""
import shlex
import subprocess
import sys

if len(sys.argv) != 2:
    sys.exit("usage: python3 rebuild_conversation.py CAPTURE_FILE")
capture_file = sys.argv[1]

FIELDS = ["tcp.stream", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "tcp.seq", "tcp.payload"]

command = ["tshark", "-n", "-r", capture_file, "-Y", "tcp.len > 0", "-T", "fields"]
for field in FIELDS:
    command += ["-e", field]
print("running:", shlex.join(command))
tshark_output = subprocess.run(command, capture_output=True, text=True, check=True).stdout

# One entry per direction of each stream, in the order the capture first shows it.
directions = {}
for line in tshark_output.splitlines():
    stream, sender_address, sender_port, receiver_address, receiver_port, seq, payload_hex = line.split("\t")
    direction = (stream, f"{sender_address}:{sender_port}", f"{receiver_address}:{receiver_port}")
    directions.setdefault(direction, []).append((int(seq), bytes.fromhex(payload_hex)))

for (stream, sender, receiver), segments in directions.items():
    segments.sort()
    sent_bytes = b"".join(payload for seq, payload in segments)
    print(f"stream {stream}, {sender} > {receiver}: {len(sent_bytes)} bytes, segments: {len(segments)}")
    print(sent_bytes.decode("ascii", errors="replace").rstrip("\n"))
```

```text
$ python3 rebuild_conversation.py conv.pcap
running: tshark -n -r conv.pcap -Y 'tcp.len > 0' -T fields -e tcp.stream -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tcp.seq -e tcp.payload
stream 0, 10.10.3.1:38142 > 10.10.3.10:12345: 33 bytes, segments: 2
user=student
password=OnTheWire4
stream 0, 10.10.3.10:12345 > 10.10.3.1:38142: 3 bytes, segments: 1
ok
$ python3 rebuild_conversation.py ref.pcap
running: tshark -n -r ref.pcap -Y 'tcp.len > 0' -T fields -e tcp.stream -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tcp.seq -e tcp.payload
stream 0, 10.0.0.4:50000 > 10.0.2.5:80: 5 bytes, segments: 1
hello
```

**Step 3: the conversation (left) and the live tshark capture (right):**

```text
$ tshark -n -i lab0 -f 'tcp port 12345' -Y 'tcp.len > 0' -T fields -e frame.number -e ip.src -e tcp.len -e tcp.payload
Capturing on 'lab0'
4       10.10.3.1       13      757365723d73747564656e740a
6       10.10.3.1       20      70617373776f72643d4f6e54686557697265340a
8       10.10.3.10      3       6f6b0a
^C3 packets captured
```

![ex6-step3](screenshots/ex6-step3.png)

1. The payloads as columns.
   - **1a.** `6f6b0a` (`ok\n`).
2. `rebuild_conversation.py` on `conv.pcap`.
   - **2a.** **33** bytes in **2** segments.
   - **2b.** `stream 0, 10.10.3.10:12345 > 10.10.3.1:38142: 3 bytes, segments: 1`
3. The live capture.
   - **3a.** **3** packets.
   - **3b.** The capture filter kept all 13 packets of the conversation, but the display filter `tcp.len > 0` showed only the 3 that carry data, and tshark counts the packets it shows; the ten setup, acknowledgment and close packets were captured and then hidden.

---

## Choice Exercise 7: pcap and pcapng: One Capture in Two Formats

**tcpdump and `dumpcap` on `lab0` at once, while one conversation runs:**

```text
$ sudo tcpdump -i lab0 -n -w both.pcap & dumpcap -i lab0 -a duration:20 -w both.pcapng
[1] 68342
Capturing on 'lab0'
libibverbs: Warning: couldn't open config directory '/etc/libibverbs.d'.
File: both.pcapng
tcpdump: listening on lab0, link-type EN10MB (Ethernet), snapshot length 262144 bytes
Packets captured: 13
Packets received/dropped on interface 'lab0': 13/0 (pcap:0/dumpcap:0/flushed:0/ps_ifdrop:0) (100.0%)
$ sudo pkill -INT -x tcpdump; sleep 1
13 packets captured
13 packets received by filter
0 packets dropped by kernel
[1]+  Done                    sudo tcpdump -i lab0 -n -w both.pcap
```

![ex7-capture](screenshots/ex7-capture.png)

**The two reads, the comparison without timestamps, `capinfos` and `ls -l`:**

```text
$ tcpdump -n -r both.pcap
reading from file both.pcap, link-type EN10MB (Ethernet), snapshot length 262144
00:22:17.865646 IP 10.10.3.1.59614 > 10.10.3.10.12345: Flags [S], seq 3623140163, win 64240, options [mss 1460,sackOK,TS val 329303131 ecr 0,nop,wscale 7], length 0
00:22:17.865683 IP 10.10.3.10.12345 > 10.10.3.1.59614: Flags [S.], seq 255951582, ack 3623140164, win 65160, options [mss 1460,sackOK,TS val 177820754 ecr 329303131,nop,wscale 7], length 0
00:22:17.865696 IP 10.10.3.1.59614 > 10.10.3.10.12345: Flags [.], ack 1, win 502, options [nop,nop,TS val 329303131 ecr 177820754], length 0
00:22:17.865761 IP 10.10.3.1.59614 > 10.10.3.10.12345: Flags [P.], seq 1:14, ack 1, win 502, options [nop,nop,TS val 329303131 ecr 177820754], length 13
00:22:17.865774 IP 10.10.3.10.12345 > 10.10.3.1.59614: Flags [.], ack 14, win 509, options [nop,nop,TS val 177820754 ecr 329303131], length 0
00:22:18.866040 IP 10.10.3.1.59614 > 10.10.3.10.12345: Flags [P.], seq 14:34, ack 1, win 502, options [nop,nop,TS val 329304131 ecr 177820754], length 20
00:22:18.866085 IP 10.10.3.10.12345 > 10.10.3.1.59614: Flags [.], ack 34, win 509, options [nop,nop,TS val 177821754 ecr 329304131], length 0
00:22:18.866179 IP 10.10.3.10.12345 > 10.10.3.1.59614: Flags [P.], seq 1:4, ack 34, win 509, options [nop,nop,TS val 177821754 ecr 329304131], length 3
00:22:18.866185 IP 10.10.3.1.59614 > 10.10.3.10.12345: Flags [.], ack 4, win 502, options [nop,nop,TS val 329304131 ecr 177821754], length 0
00:22:18.866323 IP 10.10.3.10.12345 > 10.10.3.1.59614: Flags [F.], seq 4, ack 34, win 509, options [nop,nop,TS val 177821755 ecr 329304131], length 0
00:22:18.907285 IP 10.10.3.1.59614 > 10.10.3.10.12345: Flags [.], ack 5, win 502, options [nop,nop,TS val 329304173 ecr 177821755], length 0
00:22:19.866189 IP 10.10.3.1.59614 > 10.10.3.10.12345: Flags [F.], seq 34, ack 5, win 502, options [nop,nop,TS val 329305131 ecr 177821755], length 0
00:22:19.866219 IP 10.10.3.10.12345 > 10.10.3.1.59614: Flags [.], ack 35, win 509, options [nop,nop,TS val 177822754 ecr 329305131], length 0
$ tcpdump -n -r both.pcapng
reading from file both.pcapng, link-type EN10MB (Ethernet), snapshot length 262144
00:22:17.865646 IP 10.10.3.1.59614 > 10.10.3.10.12345: Flags [S], seq 3623140163, win 64240, options [mss 1460,sackOK,TS val 329303131 ecr 0,nop,wscale 7], length 0
00:22:17.865683 IP 10.10.3.10.12345 > 10.10.3.1.59614: Flags [S.], seq 255951582, ack 3623140164, win 65160, options [mss 1460,sackOK,TS val 177820754 ecr 329303131,nop,wscale 7], length 0
00:22:17.865696 IP 10.10.3.1.59614 > 10.10.3.10.12345: Flags [.], ack 1, win 502, options [nop,nop,TS val 329303131 ecr 177820754], length 0
00:22:17.865761 IP 10.10.3.1.59614 > 10.10.3.10.12345: Flags [P.], seq 1:14, ack 1, win 502, options [nop,nop,TS val 329303131 ecr 177820754], length 13
00:22:17.865774 IP 10.10.3.10.12345 > 10.10.3.1.59614: Flags [.], ack 14, win 509, options [nop,nop,TS val 177820754 ecr 329303131], length 0
00:22:18.866040 IP 10.10.3.1.59614 > 10.10.3.10.12345: Flags [P.], seq 14:34, ack 1, win 502, options [nop,nop,TS val 329304131 ecr 177820754], length 20
00:22:18.866084 IP 10.10.3.10.12345 > 10.10.3.1.59614: Flags [.], ack 34, win 509, options [nop,nop,TS val 177821754 ecr 329304131], length 0
00:22:18.866178 IP 10.10.3.10.12345 > 10.10.3.1.59614: Flags [P.], seq 1:4, ack 34, win 509, options [nop,nop,TS val 177821754 ecr 329304131], length 3
00:22:18.866185 IP 10.10.3.1.59614 > 10.10.3.10.12345: Flags [.], ack 4, win 502, options [nop,nop,TS val 329304131 ecr 177821754], length 0
00:22:18.866323 IP 10.10.3.10.12345 > 10.10.3.1.59614: Flags [F.], seq 4, ack 34, win 509, options [nop,nop,TS val 177821755 ecr 329304131], length 0
00:22:18.907285 IP 10.10.3.1.59614 > 10.10.3.10.12345: Flags [.], ack 5, win 502, options [nop,nop,TS val 329304173 ecr 177821755], length 0
00:22:19.866189 IP 10.10.3.1.59614 > 10.10.3.10.12345: Flags [F.], seq 34, ack 5, win 502, options [nop,nop,TS val 329305131 ecr 177821755], length 0
00:22:19.866219 IP 10.10.3.10.12345 > 10.10.3.1.59614: Flags [.], ack 35, win 509, options [nop,nop,TS val 177822754 ecr 329305131], length 0
$ diff <(tcpdump -n -t -r both.pcap 2>/dev/null) <(tcpdump -n -t -r both.pcapng 2>/dev/null) && echo same packets
same packets
$ capinfos both.pcap both.pcapng
File name:           both.pcap
File type:           Wireshark/tcpdump/... - pcap
File encapsulation:  Ethernet
File timestamp precision:  microseconds (6)
Packet size limit:   file hdr: 262144 bytes
Number of packets:   13
File size:           1142 bytes
Data size:           910 bytes
Capture duration:    2.000573 seconds
First packet time:   2026-11-26 00:22:17.865646
Last packet time:    2026-11-26 00:22:19.866219
Data byte rate:      454 bytes/s
Data bit rate:       3638 bits/s
Average packet size: 70.00 bytes
Average packet rate: 6 packets/s
SHA256:              dca7588b18dda9ae7213e6103e96f697e3059d0c576ff3c715640aa62c9c6c40
SHA1:                4911f1f8164228b68df2bf1883ce57a92bc51aa9
Strict time order:   True
Number of interfaces in file: 1
Interface #0 info:
                     Encapsulation = Ethernet (1 - ether)
                     Capture length = 262144
                     Time precision = microseconds (6)
                     Time ticks per second = 1000000
                     Number of stat entries = 0
                     Number of packets = 13

File name:           both.pcapng
File type:           Wireshark/... - pcapng
File encapsulation:  Ethernet
File timestamp precision:  nanoseconds (9)
Packet size limit:   file hdr: (not set)
Number of packets:   13
File size:           1724 bytes
Data size:           910 bytes
Capture duration:    2.000573491 seconds
First packet time:   2026-11-26 00:22:17.865646328
Last packet time:    2026-11-26 00:22:19.866219819
Data byte rate:      454 bytes/s
Data bit rate:       3638 bits/s
Average packet size: 70.00 bytes
Average packet rate: 6 packets/s
SHA256:              6b068146ad689d275c57bfeaef9312ab27c84dd7d739074e68fbc4a25285c3c5
SHA1:                9eba5ed95147a38cfbae72b218c87820855101e9
Strict time order:   True
Capture hardware:    Intel(R) Xeon(R) Platinum 8370C CPU @ 2.80GHz (with SSE4.2)
Capture oper-sys:    Linux 6.8.0-1070-azure
Capture application: Dumpcap (Wireshark) 4.2.2 (Git v4.2.2 packaged as 4.2.2-1.1build3)
Number of interfaces in file: 1
Interface #0 info:
                     Name = lab0
                     Encapsulation = Ethernet (1 - ether)
                     Capture length = 262144
                     Time precision = nanoseconds (9)
                     Time ticks per second = 1000000000
                     Time resolution = 0x09
                     Operating system = Linux 6.8.0-1070-azure
                     Number of stat entries = 1
                     Number of packets = 13
$ ls -l both.pcap both.pcapng
-rw-r--r-- 1 tcpdump tcpdump 1142 Nov 26 00:22 both.pcap
-rw------- 1 yasser  yasser  1724 Nov 26 00:22 both.pcapng
```

- **1a.** `both.pcap` is **1142** bytes, `both.pcapng` **1724** bytes.
- **1b.** `both.pcapng` names its interface: **`lab0`** (`Name = lab0` in its interface block); a pcap file has no place for a name.
- **1c.** `both.pcap`: **microseconds** (6); `both.pcapng`: **nanoseconds** (9).

The two readings differ only in their timestamps, by a microsecond on two packets, since two programs stamped them independently; with `-t` (no timestamps) `diff` finds them identical and prints `same packets`.

---

## CTF Challenge 1: Find the Marked Stream and Rebuild Its Message

**`ctf_service.py`** is the guide's sender, saved as given.

**Step 1: the capture (left) while the sender runs (right):**

```text
$ dumpcap -i lab0 -f 'tcp port 12345' -w ctf.pcapng
Capturing on 'lab0'
File: ctf.pcapng
Packets captured: 96
Packets received/dropped on interface 'lab0': 96/0 (pcap:0/dumpcap:0/flushed:0/ps_ifdrop:0) (100.0%)
```

```text
$ python3 ctf_service.py
listening: 10.10.3.10:12345
sending 6 streams at once
sent
```

![ctf-capture](screenshots/ctf-capture.png)

**The capture in Wireshark:**

![ctf-wireshark](screenshots/ctf-wireshark.png)

**Step 2: the solver:**

```python
"""solve1.py: find the stream the sender marked in an IPv4 header field, and rebuild its line"""
import subprocess
import sys
from collections import defaultdict

if len(sys.argv) != 2:
    sys.exit("usage: python3 solve1.py CAPTURE_FILE")

# The IPv4 fields a socket's program can set for its own packets.
MARK_FIELDS = ["ip.ttl", "ip.dsfield", "ip.flags.df"]
FIELDS = ["tcp.stream"] + MARK_FIELDS + ["tcp.seq", "tcp.len", "tcp.payload"]

command = ["tshark", "-n", "-r", sys.argv[1], "-Y", "tcp.dstport == 12345", "-T", "fields"]
for field in FIELDS:
    command += ["-e", field]
output = subprocess.run(command, capture_output=True, text=True, check=True).stdout

marks = defaultdict(lambda: defaultdict(set))   # stream -> field -> values seen
payloads = defaultdict(list)                    # stream -> [(seq, bytes)]
for line in output.splitlines():
    values = line.split("\t")
    stream = int(values[0])
    for field, value in zip(MARK_FIELDS, values[1:1 + len(MARK_FIELDS)]):
        marks[stream][field].add(value)
    seq, length, payload_hex = values[-3:]
    if payload_hex:
        payloads[stream].append((int(seq), bytes.fromhex(payload_hex)))

for stream in sorted(marks):
    sent = sum(len(p) for _, p in payloads[stream])
    shown = "  ".join(f"{f}={','.join(sorted(v))}" for f, v in marks[stream].items())
    print(f"stream {stream}: {shown}  {sent} bytes in {len(payloads[stream])} segments")

# A marked stream holds one value in some field that no other stream holds.
marked = None
for field in MARK_FIELDS:
    for stream in marks:
        own = marks[stream][field]
        others = set().union(*(marks[s][field] for s in marks if s != stream))
        if len(own) == 1 and not own & others:
            marked = (stream, field, next(iter(own)))
            break
    if marked:
        break
if marked is None:
    sys.exit("no stream carries a value of its own")

stream, field, value = marked
print(f"marked stream: {stream} ({field} = {value}, held by no other stream)")
line = b"".join(p for _, p in sorted(payloads[stream]))
print("line:", line.decode().strip())
print("flag:", line.decode().strip().split("=", 1)[1])
```

```text
$ python3 solve1.py ctf.pcapng
stream 0: ip.ttl=64  ip.dsfield=0x00  ip.flags.df=True  30 bytes in 5 segments
stream 1: ip.ttl=64  ip.dsfield=0x00  ip.flags.df=True  33 bytes in 5 segments
stream 2: ip.ttl=64  ip.dsfield=0x00  ip.flags.df=True  30 bytes in 5 segments
stream 3: ip.ttl=47  ip.dsfield=0x00  ip.flags.df=True  34 bytes in 5 segments
stream 4: ip.ttl=64  ip.dsfield=0x00  ip.flags.df=True  31 bytes in 5 segments
stream 5: ip.ttl=64  ip.dsfield=0x00  ip.flags.df=True  29 bytes in 5 segments
marked stream: 3 (ip.ttl = 47, held by no other stream)
line: flag=FLAG{ttl_m4rk5_th3_r34l_0n3}
flag: FLAG{ttl_m4rk5_th3_r34l_0n3}
```

![ctf-solve](screenshots/ctf-solve.png)

**Flag:** `FLAG{ttl_m4rk5_th3_r34l_0n3}`

**Approach:** extract each client packet's stream number and the IPv4 fields a socket can set (TTL, DS field, DF flag) with `tshark -T fields`, find the one value that exactly one stream holds and no other does (TTL 47 on stream 3) without naming it in code, then order that stream's payloads by sequence number and join them.

---

## Anything that failed

- Nothing failed in the final runs. Two differences from the guide's Kali transcripts: Ubuntu's libpcap prints a `libibverbs` warning line, and `eth0` here is the codespace's own internet link, busy with its remote-session traffic (349 packets in 30 s, none of them the conversation).
- The first comparison of `both.pcap` and `both.pcapng` with timestamps showed two 1-µs differences; comparing with `-t` confirmed the packets are the same.

## AI Assistance

- **Tool:** Claude (Anthropic), via Claude Code.
- **What it did:** set up the lab environment, assisted through code implementations, and drafted the answers.
- **What I did myself:** prompting, implementation, running the code, and taking screenshots from outputs.
