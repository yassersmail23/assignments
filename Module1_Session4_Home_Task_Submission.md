# Module 1 · Session 4 — Home Task Submission

## Reading Traffic: Wireshark and tcpdump

**Name:** Yasser Mohamed Ismail

**Date:** 28 November 2026

> **Run environment.** Every run below was made as the user `yasser` in a GitHub Codespace (Ubuntu 24.04, Docker) standing in for the Kali VM, in `~/cyberlabs/Module1-Network-Attacks-and-Defense/Session4`, with the Practical Guide's lab (bridge `lab0`, target `netlab-target-1` at `10.10.3.10`). `make_login_traffic.py` is the guide's, saved as given. Prompts are shortened to `$`. See **AI Assistance** at the end.

---

## Before You Start

```text
$ cd ~/cyberlabs/Module1-Network-Attacks-and-Defense/Session3/lab
$ docker compose down 2>&1 | tail -3
$ cd ~/cyberlabs/Module1-Network-Attacks-and-Defense/Session4/lab
$ docker compose up -d 2>&1 | tail -3
 Container netlab-target-1 Running 
$ docker compose ps
NAME              IMAGE         COMMAND            SERVICE   CREATED              STATUS              PORTS
netlab-target-1   alpine:3.24   "sleep infinity"   target    About a minute ago   Up About a minute   
$ cd ..
$ ping -c 2 10.10.3.10
PING 10.10.3.10 (10.10.3.10) 56(84) bytes of data.
64 bytes from 10.10.3.10: icmp_seq=1 ttl=64 time=0.065 ms
64 bytes from 10.10.3.10: icmp_seq=2 ttl=64 time=0.074 ms

--- 10.10.3.10 ping statistics ---
2 packets transmitted, 2 received, 0% packet loss, time 1016ms
rtt min/avg/max/mdev = 0.065/0.069/0.074/0.004 ms
```

## The Traffic to Read

```text
$ time python3 make_login_traffic.py
listening: 10.10.3.10 on ports 4141, 5151, 6161
done

real    0m28.319s
user    0m0.105s
sys     0m0.067s
```

---

# Pair 1: Selecting Traffic Before the Copy

## Task 1: Match Password Segments by Their Bytes

**The filter.** `pass` is `70 61 73 73` in ASCII (`p` = 0x70, `a` = 0x61, `s` = 0x73), compared as one 4-byte number. The payload's offset is the TCP header length, computed from the data-offset field in `tcp[12]`:

```text
tcp[((tcp[12] & 0xf0) >> 2):4] = 0x70617373
```

**Step 1: the live capture (left) while the logins run (right):**

```text
$ dumpcap -i lab0 -f 'tcp[((tcp[12] & 0xf0) >> 2):4] = 0x70617373' -w pass.pcapng
Capturing on 'lab0'
File: pass.pcapng
Packets captured: 9
Packets received/dropped on interface 'lab0': 9/0 (pcap:0/dumpcap:0/flushed:0/ps_ifdrop:0) (100.0%)
```

```text
$ python3 make_login_traffic.py
listening: 10.10.3.10 on ports 4141, 5151, 6161
done
```

![ht1-capture](screenshots/ht1-capture.png)

**The read-back of `pass.pcapng`, its packet count, and a count of any `user=`, `ok` or `denied` lines in it:**

```text
$ tcpdump -n -A -r pass.pcapng
reading from file pass.pcapng, link-type EN10MB (Ethernet), snapshot length 262144
22:42:43.132465 IP 10.10.3.1.44776 > 10.10.3.10.4141: Flags [P.], seq 1381669594:1381669615, ack 2510314061, win 502, options [nop,nop,TS val 1865907316 ecr 2552076223], length 21
E..I..@.@...

..

.
...-RZ....ZM.....Z.....
o7|t....password=Spring2026!

22:42:46.135187 IP 10.10.3.1.40548 > 10.10.3.10.5151: Flags [P.], seq 320033266:320033285, ack 1826510625, win 502, options [nop,nop,TS val 1865910318 ecr 2552079225], length 19
E..G..@.@.U.

..

.
.d....Q.l.W!.....X.....
o7.....ypassword=hunter2xZ

22:42:49.137871 IP 10.10.3.1.50848 > 10.10.3.10.6161: Flags [P.], seq 2693659181:2693659201, ack 2532990329, win 502, options [nop,nop,TS val 1865913321 ecr 2552082228], length 20
E..H~.@.@...

..

.
.......-..]y.....Y.....
o7.....4password=Tr0ub4dour

22:42:52.140621 IP 10.10.3.1.42756 > 10.10.3.10.4141: Flags [P.], seq 3291635572:3291635592, ack 242551508, win 502, options [nop,nop,TS val 1865916324 ecr 2552085231], length 20
E..Hw.@.@...

..

.
...-.2_t.u
......Y.....
o7......password=Winter2025

22:42:55.143067 IP 10.10.3.1.36346 > 10.10.3.10.5151: Flags [P.], seq 2514403440:2514403460, ack 21981947, win 502, options [nop,nop,TS val 1865919326 ecr 2552088233], length 20
E..H..@.@.c.

..

.
.......p.Oj......Y.....
o7.^....password=Summer2026

22:42:58.145717 IP 10.10.3.1.57372 > 10.10.3.10.6161: Flags [P.], seq 2304748066:2304748086, ack 1150769537, win 502, options [nop,nop,TS val 1865922329 ecr 2552091236], length 20
E..H,\@.@..5

..

.
....._."D.Y......Y.....
o7.....dpassword=Autumn2026

22:43:01.148606 IP 10.10.3.1.58524 > 10.10.3.10.4141: Flags [P.], seq 2544467193:2544467212, ack 2802725810, win 502, options [nop,nop,TS val 1865925332 ecr 2552094239], length 19
E..G..@.@.@.

..

.
...-..|...3......X.....
o7......password=P@ssw0rd1

22:43:04.151442 IP 10.10.3.1.37562 > 10.10.3.10.5151: Flags [P.], seq 2515086703:2515086722, ack 1892553655, win 502, options [nop,nop,TS val 1865928335 ecr 2552097242], length 19
E..G..@.@.,.

..

.
......-op........X.....
o7......password=letmein99

22:43:07.154246 IP 10.10.3.1.46578 > 10.10.3.10.6161: Flags [P.], seq 1666722783:1666722801, ack 2621295230, win 502, options [nop,nop,TS val 1865931338 ecr 2552100244], length 18
E..F..@.@.;.

..

.
....cX+..=.~.....W.....
o7.J....password=qwerty12

$ tcpdump -n -r pass.pcapng | wc -l
reading from file pass.pcapng, link-type EN10MB (Ethernet), snapshot length 262144
9
$ tcpdump -n -A -r pass.pcapng | grep -cE 'user=|^ok|denied'
reading from file pass.pcapng, link-type EN10MB (Ethernet), snapshot length 262144
0
```

![ht1-read](screenshots/ht1-read.png)

**Step 2: the compiled program:**

```text
$ tcpdump -d 'tcp[((tcp[12] & 0xf0) >> 2):4] = 0x70617373'
Warning: assuming Ethernet
(000) ldh      [12]
(001) jeq      #0x800           jt 2    jf 15
(002) ldb      [23]
(003) jeq      #0x6             jt 4    jf 15
(004) ldh      [20]
(005) jset     #0x1fff          jt 15   jf 6
(006) ldxb     4*([14]&0xf)
(007) ldb      [x + 26]
(008) and      #0xf0
(009) rsh      #2
(010) add      x
(011) tax      
(012) ld       [x + 14]
(013) jeq      #0x70617373      jt 14   jf 15
(014) ret      #262144
(015) ret      #0
```

![ht1-bpf](screenshots/ht1-bpf.png)

1. The live capture.
   - **1a.** **9** segments, one per login attempt, and every one is a `password=` line: the check for `user=`, `ok` and `denied` lines found **0**.
2. The compiled program.
   - **1b.** Instruction **(012) `ld [x + 14]`** loads the first four payload bytes, and (013) compares them with `0x70617373`. Before it, (000)–(005) check the frame is IPv4, TCP, and not a later fragment. (006) `ldxb 4*([14]&0xf)` puts the IPv4 header length in X. (007) `ldb [x + 26]` loads the TCP header's byte 12 (14 + X + 12). (008) `and #0xf0` and (009) `rsh #2` turn its data offset into the TCP header length in bytes. (010) `add x` adds the IPv4 header length, and (011) `tax` moves the sum into X. So `x + 14` lands on the first payload byte whatever the IPv4 or TCP header length is, where the guide's `tcp[13]` filter needed only the fixed `ldb`.

## Task 2: Limit a Capture to Headers With a Snapshot Length

**Step 1: the TCP header length of the data segments:**

```text
$ tshark -n -r pass.pcapng -Y 'tcp.len > 0' -T fields -e tcp.hdr_len | sort -u
32
```

Snapshot length = 14 (Ethernet) + 20 (IPv4) + 32 (TCP) = **66**.

**Step 2: both captures (left) while the logins run (right):**

```text
$ dumpcap -q -i lab0 -f 'tcp portrange 4141-6161' -s 66 -a duration:40 -w sensor.pcapng & dumpcap -q -i lab0 -f 'tcp portrange 4141-6161' -a duration:40 -w full.pcapng &
[1] 4302
[2] 4303
$ Capturing on 'lab0'
Capturing on 'lab0'
File: sensor.pcapng
File: full.pcapng
Packets captured: 117
Packets captured: 117
Packets received/dropped on interface 'lab0': 117/0 (pcap:0/dumpcap:0/flushed:0/ps_ifdrop:0) (100.0%)
Packets received/dropped on interface 'lab0': 117/0 (pcap:0/dumpcap:0/flushed:0/ps_ifdrop:0) (100.0%)

[1]-  Done                    dumpcap -q -i lab0 -f 'tcp portrange 4141-6161' -s 66 -a duration:40 -w sensor.pcapng
[2]+  Done                    dumpcap -q -i lab0 -f 'tcp portrange 4141-6161' -a duration:40 -w full.pcapng
```

```text
$ python3 make_login_traffic.py
listening: 10.10.3.10 on ports 4141, 5151, 6161
done
```

![ht2-capture](screenshots/ht2-capture.png)

**Step 3: the two `grep` counts and `capinfos`:**

```text
$ tcpdump -n -A -r full.pcapng | grep -c 'password='
reading from file full.pcapng, link-type EN10MB (Ethernet), snapshot length 262144
9
$ tcpdump -n -A -r sensor.pcapng | grep -c 'password='
reading from file sensor.pcapng, link-type EN10MB (Ethernet), snapshot length 66
0
$ echo $?
1
$ capinfos -c -l sensor.pcapng
File name:           sensor.pcapng
Packet size limit:   file hdr: (not set)
Packet size limit:   inferred: 66 bytes
Number of packets:   117
```

![ht2-step3](screenshots/ht2-step3.png)

1. The snapshot length.
   - **2a.** **32** bytes: the 20-byte minimum plus 12 bytes of options (two NOPs and the timestamp).
   - **2b.** **66** bytes, which `capinfos` confirms as the inferred packet size limit of `sensor.pcapng`.
2. The two captures.
   - **2c.** **9**.
   - **2d.** **9** in `full.pcapng` and **0** in `sensor.pcapng` (the `grep` exit status 1 means no match), although both files hold the same **117** packets. The capture filter decides **which packets** are copied, and it was the same for both. The snapshot length decides **how many bytes of each kept packet** are written, and 66 bytes ends exactly where the data segments' payload begins, so the addresses, ports, flags and sequence numbers were kept but no `password=` byte ever reached the sensor file.

---

# Pair 2: Reconstructing a Login Service After the Copy

## Task 3: Reconstruct Each Login From Its Stream

```python
"""harvest_logins.py: reconstruct each login conversation from a capture, one stream at a time."""
import subprocess
import sys

if len(sys.argv) != 2:
    sys.exit("usage: python3 harvest_logins.py CAPTURE_FILE")
capture_file = sys.argv[1]

TARGET_ADDRESS = "10.10.3.10"
FIELDS = ["tcp.stream", "ip.src", "tcp.srcport", "tcp.payload"]

command = ["tshark", "-n", "-r", capture_file, "-Y", "tcp.len > 0", "-T", "fields"]
for field in FIELDS:
    command += ["-e", field]
tshark_output = subprocess.run(command, capture_output=True, text=True, check=True).stdout

# One record per stream: the client's port, the bytes it sent, the bytes the target sent.
streams = {}
for line in tshark_output.splitlines():
    stream, source_address, source_port, payload_hex = line.split("\t")
    record = streams.setdefault(stream, {"client_port": "", "from_client": b"", "from_target": b""})
    payload = bytes.fromhex(payload_hex)
    if source_address == TARGET_ADDRESS:
        record["from_target"] += payload
    else:
        record["from_client"] += payload
        record["client_port"] = source_port


def field_value(text, name):
    """Return the value of a "name=value" line in text, or "" when it is absent."""
    for raw_line in text.splitlines():
        if raw_line.startswith(name + "="):
            return raw_line[len(name) + 1:]
    return ""


print(f"{'stream':>6}  {'client':>6}  {'user':<8}  {'password':<14}  result")
for stream in sorted(streams, key=int):
    record = streams[stream]
    sent = record["from_client"].decode("ascii", errors="replace")
    answer = record["from_target"].decode("ascii", errors="replace").strip()
    user = field_value(sent, "user")
    password = field_value(sent, "password")
    result = answer.split(" ", 1)[0] if answer else "(no answer)"
    print(f"{stream:>6}  {record['client_port']:>6}  {user:<8}  {password:<14}  {result}")
```

```text
$ python3 harvest_logins.py full.pcapng
stream  client  user      password        result
     0   44552  alice     Spring2026!     ok
     1   46324  bob       hunter2xZ       ok
     2   37252  carol     Tr0ub4dour      ok
     3   37000  dave      Winter2025      denied
     4   46444  dave      Summer2026      denied
     5   54412  dave      Autumn2026      denied
     6   37086  dave      P@ssw0rd1       denied
     7   51580  dave      letmein99       denied
     8   44688  eve       qwerty12        denied
```

![ht3](screenshots/ht3.png)

1. The reconstructed logins.
   - **1a.** **`ok`**: carol's password `Tr0ub4dour` was accepted.
   - **1b.** **6** (five for `dave`, one for `eve`).
   - **1c.** Each login is its own TCP connection, and tshark numbers a stream by its two addresses and two ports. Every attempt came from a new client port, so it has its own stream number, and both directions of one connection share it. The user line, the password line and the target's answer of one login therefore land in one record, however the logins are interleaved in time or reuse a server port, and `ip.src` then says which direction each segment went.

## Task 4: Flag an Account With Many Denied Logins

```python
"""flag_failed_logins.py: count each account's denied logins from the target's replies, and flag the ones at or above a threshold.

Reads only the replies the target sends ("ok user=NAME" or "denied user=NAME"),
never a client's segment, so no password is read.
"""
import subprocess
import sys

TARGET_ADDRESS = "10.10.3.10"


def read_replies(capture_file):
    """Return the text of every data-carrying segment the target sent."""
    command = [
        "tshark", "-n", "-r", capture_file,
        "-Y", f"ip.src == {TARGET_ADDRESS} && tcp.len > 0",
        "-T", "fields", "-e", "tcp.payload",
    ]
    output = subprocess.run(command, capture_output=True, text=True, check=True).stdout
    return [bytes.fromhex(line).decode("ascii", errors="replace")
            for line in output.splitlines() if line]


def count_denials(replies):
    """Return {account: denied count} for every account that got a reply."""
    denials = {}
    for reply in replies:
        for line in reply.splitlines():
            parts = line.split()
            if len(parts) != 2 or not parts[1].startswith("user="):
                continue
            result, account = parts[0], parts[1][len("user="):]
            denials.setdefault(account, 0)
            if result == "denied":
                denials[account] += 1
    return denials


def main():
    if len(sys.argv) not in (2, 3):
        sys.exit("usage: python3 flag_failed_logins.py CAPTURE_FILE [THRESHOLD]")
    capture_file = sys.argv[1]
    try:
        threshold = int(sys.argv[2]) if len(sys.argv) == 3 else 3
    except ValueError:
        sys.exit("THRESHOLD must be a whole number")

    denials = count_denials(read_replies(capture_file))

    print(f"{'account':<10} denied")
    for account, count in sorted(denials.items(), key=lambda item: (-item[1], item[0])):
        print(f"{account:<10} {count}")

    flagged = [account for account, count in denials.items() if count >= threshold]
    print(f"\nthreshold: {threshold} denied")
    if flagged:
        for account in sorted(flagged, key=lambda name: -denials[name]):
            print(f"FLAGGED: {account} ({denials[account]} denied)")
    else:
        print("no account at or above the threshold")


if __name__ == "__main__":
    main()
```

**With the default threshold, and with a threshold of 6:**

```text
$ python3 flag_failed_logins.py full.pcapng
account    denied
dave       5
eve        1
alice      0
bob        0
carol      0

threshold: 3 denied
FLAGGED: dave (5 denied)
$ python3 flag_failed_logins.py full.pcapng 6
account    denied
dave       5
eve        1
alice      0
bob        0
carol      0

threshold: 6 denied
no account at or above the threshold
```

![ht4](screenshots/ht4.png)

1. The detector's output.
   - **1a.** **`dave`**.
   - **1b.** **5** denied replies.
   - **1c.** A real user mistypes once or twice and then gets in, but many denials on one account in a short time means someone is trying passwords they do not know. The target's own answers say this, so the defender needs no password to see it. A patient attacker stays under the threshold by guessing slowly, a few tries per window spread over hours or days; by spreading guesses over many accounts (password spraying: one or two common passwords per account); or by sending them from many addresses. A detector counts over time windows, per source and across all accounts to catch these.

---

## Anything that failed

- Nothing failed in the final runs. The codespace's `nc` is Ubuntu's `netcat-openbsd` rather than Kali's `netcat-traditional`; it accepts the same `-i 1` and `-q 1` options, and every attempt arrived as separate `user=` and `password=` segments with a reply, as the generator expects. A full run took about 28 seconds rather than twenty. Client ports and sequence numbers differ on every run.

## AI Assistance

- **Tool:** Claude (Anthropic), via Claude Code.
- **What it did:** set up the lab environment, assisted through code implementations, and drafted the answers.
- **What I did myself:** prompting, implementation, running the code, and taking screenshots from outputs.
