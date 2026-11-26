# Module 0 · Session 5 — Practical Guide Submission

## Python Essentials for Cybersecurity

**Name:** Yasser Mohamed Ismail

**Date:** 26 November 2026

> **Run environment.** Every run below was made as the user `yasser` in a GitHub Codespace (Ubuntu 24.04) standing in for the Kali VM, using the operating system's own `python3` (`/usr/bin/python3`, Python 3.12, Debian-packaged and "externally managed" like Kali's), in a working folder laid out as the guide asks (`~/session5`). Prompts are shortened to `$` / `(.venv) $`, as the guide's own transcripts do. See **AI Assistance** at the end.

---

## Setup: the sample files

```text
$ python3 make_samples.py
wrote access.log, addrs.bin and bad.bin
```

---

## Exercise 1: Give a Project Its Own Python

**`which python3` and `$PATH`, inside the environment, and `pip show requests` inside it:**

```text
$ python3 -m venv .venv
$ source .venv/bin/activate
(.venv) $ which python3
/home/yasser/session5/.venv/bin/python3
(.venv) $ echo $PATH
/home/yasser/session5/.venv/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
(.venv) $ pip install requests 2>&1 | tail -1
Successfully installed certifi-2026.11.20 charset_normalizer-3.5.3 idna-3.20 requests-2.34.2 urllib3-2.8.0
(.venv) $ pip show requests
Name: requests
Version: 2.34.2
Summary: Python HTTP for Humans.
Home-page: 
Author: 
Author-email: Kenneth Reitz <me@kennethreitz.org>
License: Apache-2.0
Location: /home/yasser/session5/.venv/lib/python3.12/site-packages
Requires: certifi, charset_normalizer, idna, urllib3
Required-by: 
```

**Outside the environment (`deactivate`, then `python3 -m pip show requests`):**

```text
$ deactivate 2>/dev/null; source .venv/bin/activate
(.venv) $ deactivate
$ python3 -m pip show requests
Name: requests
Version: 2.31.0
Summary: Python HTTP for Humans.
Home-page: https://requests.readthedocs.io
Author: Kenneth Reitz
Author-email: me@kennethreitz.org
License: Apache 2.0
Location: /usr/lib/python3/dist-packages
Requires: 
Required-by: 
```

**`hello.py`:**

```python
#!/usr/bin/env python3
print("This script runs on its own.")
```

**The four `hello.py` commands:**

```text
$ deactivate 2>/dev/null; source .venv/bin/activate
(.venv) $ deactivate
$ python3 -m pip show requests
Name: requests
Version: 2.31.0
Summary: Python HTTP for Humans.
Home-page: https://requests.readthedocs.io
Author: Kenneth Reitz
Author-email: me@kennethreitz.org
License: Apache 2.0
Location: /usr/lib/python3/dist-packages
Requires: 
Required-by: 
$ source .venv/bin/activate
(.venv) $ python3 hello.py
This script runs on its own.
(.venv) $ ./hello.py
bash: ./hello.py: Permission denied
(.venv) $ chmod +x hello.py
(.venv) $ ./hello.py
This script runs on its own.
```

**Screenshot (`ex1-venv.png`):**

![ex1-venv](screenshots/ex1-venv.png)

**Notes for the Exercise 1 questions**

- Inside the environment, `which python3` names `~/session5/.venv/bin/python3`, because activation put `.venv/bin` first on `PATH`, so the shell's search stops there.
- The two `Location:` lines differ: the environment's copy is in `~/session5/.venv/lib/python3.12/site-packages`, the operating system's in `/usr/lib/python3/dist-packages`, the same place as on Kali. Installing into the environment never touches the copy the system's own tools depend on. (On Kali, `Required-by:` lists those tools; this Ubuntu machine has none installed that need `requests`, so the line is empty.)
- `./hello.py` first failed with `Permission denied`: a new file has no execute bit. `chmod +x` set it, and the shebang `#!/usr/bin/env python3` told the system which program reads the file.

---

## Exercise 2: Take One Log Line Apart

```python
# @starter logline.py
# logline.py: take one firewall log line apart
#                 1         2         3         4         5         6
#       012345678901234567890123456789012345678901234567890123456789012345678
LINE = "2026-10-05 09:14:03 DENY  10.0.0.23       51544 10.0.0.5         3389"

date = LINE[0:10]
time = LINE[11:19]
action = LINE[20:25].strip()
src_host = LINE[26:42].strip()
src_port = int(LINE[42:47])
dst_host = LINE[48:65].strip()
dst_port = int(LINE[65:69])

print(f"{date} at {time}: {action}")
print(f"from {src_host}:{src_port} to {dst_host}:{dst_port}")
print(f"destination port in hex: {dst_port:#06x}, in binary: {dst_port:016b}")
print("denied:", action == "DENY")

port = int(input("Port to check: "))
print("valid port:", 0 <= port <= 65535)
print("matches the destination:", port == dst_port)
```

**Run with `3389`:**

```text
(.venv) $ python3 logline.py
2026-10-05 at 09:14:03: DENY
from 10.0.0.23:51544 to 10.0.0.5:3389
destination port in hex: 0x0d3d, in binary: 0000110100111101
denied: True
Port to check: 3389
valid port: True
matches the destination: True
```

**Run with `rdp`, then `echo $?`:**

```text
(.venv) $ python3 logline.py
2026-10-05 at 09:14:03: DENY
from 10.0.0.23:51544 to 10.0.0.5:3389
destination port in hex: 0x0d3d, in binary: 0000110100111101
denied: True
Port to check: rdp
Traceback (most recent call last):
  File "/home/yasser/session5/logline.py", line 20, in <module>
    port = int(input("Port to check: "))
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
ValueError: invalid literal for int() with base 10: 'rdp'
(.venv) $ echo $?
1
```

**Screenshot (`ex2-logline.png`):**

![ex2-logline](screenshots/ex2-logline.png)

**Notes for the Exercise 2 questions**

- The fields are cut by position: action `[20:25]`, source host `[26:42]`, source port `[42:47]`, destination host `[48:65]`, destination port `[65:69]`. `.strip()` removes the padding, and `int()` turns the port digits into a number.
- `{dst_port:#06x}` prints `0x0d3d` (hex, `0x` prefix, six characters wide) and `{dst_port:016b}` prints `0000110100111101` (16 binary digits).
- Typing `rdp` makes `int()` raise `ValueError: invalid literal for int() with base 10: 'rdp'`; nothing handles it, so Python prints the traceback and ends with exit status `1`.

---

## Exercise 3: Tally a Firewall's Day

```python
# tally.py: summarize one day of firewall decisions
EVENTS = [
    ("10.0.0.23", 3389, "DENY"),
    ("10.0.0.7", 443, "ALLOW"),
    ("10.0.0.7", 80, "ALLOW"),
    ("10.0.0.41", 22, "DENY"),
    ("10.0.0.23", 3389, "DENY"),
    ("10.0.0.9", 70000, "DENY"),
    ("10.0.0.12", 53, "ALLOW"),
    ("10.0.0.41", 22, "DENY"),
    ("10.0.0.7", 443, "ALLOW"),
    ("10.0.0.15", -1, "ALLOW"),
    ("10.0.0.23", 445, "DENY"),
]
SERVICES = {22: "ssh", 53: "dns", 80: "http", 443: "https", 3389: "rdp"}

skipped = 0
actions = {}
sources = set()
denied_ports = {}

for host, port, action in EVENTS:
    if not 0 <= port <= 65535:
        skipped += 1
        continue
    actions[action] = actions.get(action, 0) + 1
    sources.add(host)
    if action == "DENY":
        denied_ports[port] = denied_ports.get(port, 0) + 1

print(f"Skipped {skipped} events with an impossible port")
for action, count in actions.items():
    print(f"{action} {count}")
print(f"Unique sources: {len(sources)}")
print("Denied by port:")
for port, count in denied_ports.items():
    print(f"  {port} ({SERVICES.get(port, 'unknown')}): {count}")
```

```text
(.venv) $ python3 tally.py
Skipped 2 events with an impossible port
DENY 5
ALLOW 4
Unique sources: 4
Denied by port:
  3389 (rdp): 2
  22 (ssh): 2
  445 (unknown): 1
```

**Screenshot (`ex3-tally.png`):**

![ex3-tally](screenshots/ex3-tally.png)

**Notes for the Exercise 3 questions**

- Two events (ports `70000` and `-1`) are outside 0–65535: the loop counts them and `continue`s before any count sees them.
- `actions` is a dictionary of counts (`counts.get(key, 0) + 1`); `sources` is a set, so `10.0.0.23` seen three times counts once (4 unique sources).
- `DENY` prints before `ALLOW` because a dictionary keeps keys in first-insertion order, and the first event is a denial. Port 445 is not in `SERVICES`, so `.get(port, "unknown")` gives `unknown`.

---

## Exercise 4: Split a Script Into a Module

**`endpoint.py`:**

```python
# @starter endpoint.py
"""endpoint.py: functions for host:port text"""

SERVICES = {22: "ssh", 53: "dns", 80: "http", 443: "https", 3389: "rdp"}


def parse_endpoint(text):
    """Split "host:port" into a (host, port) tuple, the port an int."""
    host, port = text.split(":")
    return host, int(port)


def is_valid_port(port):
    """Return True when port is a number from 0 to 65535."""
    return 0 <= port <= 65535


def describe(host, port, label="unknown"):
    """Return one line naming the endpoint and its service."""
    service = SERVICES.get(port, label)
    return f"{host} port {port} ({service})"


def main():
    print(parse_endpoint("10.0.0.5:22"))
    print(describe("10.0.0.5", 22))
    print(describe("10.0.0.9", 8080, label="not listed"))


if __name__ == "__main__":
    main()
```

**`check.py`:**

```python
# @starter check.py
"""check.py: describe a list of endpoints with endpoint.py"""
import endpoint

ENDPOINTS = ["10.0.0.5:22", "10.0.0.7:443", "10.0.0.9:8080", "10.0.0.9:70000"]


def main():
    for text in ENDPOINTS:
        host, port = endpoint.parse_endpoint(text)
        if endpoint.is_valid_port(port):
            print(endpoint.describe(host, port))
        else:
            print(f"{text}: not a valid port")


if __name__ == "__main__":
    main()
```

```text
(.venv) $ python3 endpoint.py
('10.0.0.5', 22)
10.0.0.5 port 22 (ssh)
10.0.0.9 port 8080 (not listed)
(.venv) $ python3 check.py
10.0.0.5 port 22 (ssh)
10.0.0.7 port 443 (https)
10.0.0.9 port 8080 (unknown)
10.0.0.9:70000: not a valid port
```

**Screenshot (`ex4-check.png`):**

![ex4-check](screenshots/ex4-check.png)

**Notes for the Exercise 4 questions**

- `parse_endpoint` returns a tuple, unpacked by the caller as `host, port = ...`.
- `describe("10.0.0.9", 8080)` uses the default `label="unknown"`; the test call passes `label="not listed"`.
- `import endpoint` runs `endpoint.py` once, but `__name__` is then `"endpoint"`, not `"__main__"`, so the main guard skips `main()` and none of its three test lines appear in `check.py`'s output.

---

## Exercise 5: Read a Log That Has Bad Lines

```python
# clean.py: copy the well-formed lines of access.log to clean.log
SOURCE = "access.log"
TARGET = "clean.log"


def main():
    try:
        with open(SOURCE) as f:
            text = f.read()
    except FileNotFoundError:
        raise SystemExit(f"{SOURCE} not found")

    kept = 0
    skipped = 0
    with open(TARGET, "w") as out:
        for line in text.splitlines():
            try:
                time, host, port = line.split()
                port = int(port)
            except ValueError:
                skipped += 1
                continue
            out.write(f"{time} {host} {port}\n")
            kept += 1
    print(f"kept {kept}, skipped {skipped}, wrote {TARGET}")


if __name__ == "__main__":
    main()
```

**`python3 clean.py`, `cat clean.log`, and the run from `/tmp` with `echo $?`:**

```text
(.venv) $ python3 clean.py
kept 4, skipped 2, wrote clean.log
(.venv) $ cat clean.log
09:14:03 10.0.0.23 3389
09:14:41 10.0.0.7 443
09:15:52 10.0.0.7 80
09:16:30 10.0.0.41 22
(.venv) $ cd /tmp
(.venv) $ python3 ~/session5/clean.py
access.log not found
(.venv) $ echo $?
1
(.venv) $ cd ~/session5
```

**Screenshot (`ex5-clean.png`):**

![ex5-clean](screenshots/ex5-clean.png)

### Reading a traceback

1. The last line.
   - **1a.** `ValueError`.
   - **1b.** `port out of range: 70000`.
2. The calls that led there.
   - **2a.** The function `check`.
   - **2b.** Line 3 of the file (`raise ValueError(...)`).
   - **2c.** Line 7 (`print("Using port", check(70000))`).
3. How the run ended.
   - **3a.** Exit status `1`.

**Notes for the Exercise 5 questions**

- The two skipped lines are `09:15:10 10.0.0.41 ssh` (the port is not a number: `int()` raises `ValueError`) and `09:16:00 10.0.0.12` (only two fields: unpacking into three names raises `ValueError`), so one `except ValueError` handles both.
- From `/tmp` the script fails because `open("access.log")` is relative to the current folder, not the script's; `raise SystemExit("access.log not found")` prints one line and exits with status 1, no traceback.

---

## Exercise 6: Decode a Binary Address File

```python
# @starter readaddrs.py
"""readaddrs.py: list the addresses stored in a tagged binary file"""

TAG = b"ADR1"


def main():
    name = input("Address file: ")
    try:
        with open(name, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        raise SystemExit(f"{name} not found")
    if data[0:4] != TAG:
        raise SystemExit(f"{name}: wrong tag {data[0:4]}")
    count = data[4]
    size = 5 + 4 * count
    if len(data) != size:
        raise SystemExit(f"{name}: needs {size} bytes, has {len(data)}")
    print(f"tag {data[0:4].decode('ascii')}, {count} addresses")
    for start in range(5, size, 4):
        chunk = data[start:start + 4]
        a, b, c, d = chunk
        print(f"{a}.{b}.{c}.{d}  {chunk.hex(' ')}")


if __name__ == "__main__":
    main()
```

**The runs on `addrs.bin`, `bad.bin` and `short.bin`, with `echo $?`:**

```text
(.venv) $ python3 readaddrs.py
Address file: addrs.bin
tag ADR1, 3 addresses
10.0.0.5  0a 00 00 05
10.0.0.7  0a 00 00 07
192.168.1.10  c0 a8 01 0a
(.venv) $ python3 readaddrs.py
Address file: bad.bin
bad.bin: wrong tag b'ADR2'
(.venv) $ echo $?
1
(.venv) $ head -c 12 addrs.bin > short.bin
(.venv) $ python3 readaddrs.py
Address file: short.bin
short.bin: needs 17 bytes, has 12
(.venv) $ echo $?
1
```

**Screenshot (`ex6-readaddrs.png`):**

![ex6-readaddrs](screenshots/ex6-readaddrs.png)

**Notes for the Exercise 6 questions**

- `data[0:4]` is a slice, so it is `bytes` and compares with `b"ADR1"`; `data[4]` is an index, so it is an `int` (3), the count.
- The expected size is `5 + 4 * count = 17`; `short.bin` holds 12, so the reader refuses it instead of decoding garbage.
- Checking the tag and the length first is what stops a wrong kind of file, or a truncated one, from being read silently as addresses.

---

## Exercise 7: Turn a Script Into a Command-Line Tool

### 7a: `lines.py`

```python
# lines.py: count the lines of a file named on the command line
import sys

if len(sys.argv) > 2:
    raise SystemExit("usage: python3 lines.py [file]")
name = sys.argv[1] if len(sys.argv) == 2 else "access.log"
with open(name) as f:
    count = len(f.read().splitlines())
print(f"{name}: {count} lines")
```

```text
(.venv) $ python3 lines.py
access.log: 6 lines
(.venv) $ python3 lines.py clean.log
clean.log: 4 lines
(.venv) $ python3 lines.py access.log clean.log
usage: python3 lines.py [file]
(.venv) $ echo $?
1
```

### 7b: `addrcheck.py`

```python
# addrcheck.py: check an address, and optionally a port, from the command line
import argparse
import ipaddress


def main():
    parser = argparse.ArgumentParser(description="Check an address and a port.")
    parser.add_argument("address", type=ipaddress.ip_address, help="the address to check")
    parser.add_argument("--port", type=int, help="a port to check with it")
    args = parser.parse_args()

    print(f"{args.address} is an IPv{args.address.version} address")
    if args.port is None:
        print("no port given")
    elif 0 <= args.port <= 65535:
        print(f"port {args.port} is valid")
    else:
        raise SystemExit(f"port {args.port} is out of range")


if __name__ == "__main__":
    main()
```

```text
(.venv) $ python3 addrcheck.py -h
usage: addrcheck.py [-h] [--port PORT] address

Check an address and a port.

positional arguments:
  address      the address to check

options:
  -h, --help   show this help message and exit
  --port PORT  a port to check with it
(.venv) $ python3 addrcheck.py 10.0.0.5 --port 22
10.0.0.5 is an IPv4 address
port 22 is valid
(.venv) $ python3 addrcheck.py 2001:db8::1
2001:db8::1 is an IPv6 address
no port given
```

**The three failing runs, each with `echo $?`:**

```text
(.venv) $ python3 addrcheck.py 10.0.0.256
usage: addrcheck.py [-h] [--port PORT] address
addrcheck.py: error: argument address: invalid ip_address value: '10.0.0.256'
(.venv) $ echo $?
2
(.venv) $ python3 addrcheck.py 10.0.0.5 --port ssh
usage: addrcheck.py [-h] [--port PORT] address
addrcheck.py: error: argument --port: invalid int value: 'ssh'
(.venv) $ echo $?
2
(.venv) $ python3 addrcheck.py 10.0.0.5 --port 70000
10.0.0.5 is an IPv4 address
port 70000 is out of range
(.venv) $ echo $?
1
```

**Screenshot (`ex7-addrcheck.png`):**

![ex7-addrcheck](screenshots/ex7-addrcheck.png)

**Notes for the Exercise 7 questions**

- argparse wrote the whole `-h` page and both `error:` lines from the description, the help texts and `type=`; a value it cannot convert (`10.0.0.256`, `ssh`) is rejected before `main()`'s own code runs, with exit status **2**.
- `70000` is a valid `int`, so argparse accepts it, and the program's own check ends the run with `raise SystemExit(...)`, exit status **1**. A calling script can tell a mistyped command (2) from a failed check (1).

---

## Anything that failed

- No exercise failed in its final form. The runs were made in a GitHub Codespace (Ubuntu 24.04) instead of Kali; to match Kali, the operating system's own `python3` and its Debian-packaged `requests` (`python3-requests`) were used, so the copy outside the environment is in `/usr/lib/python3/dist-packages`, as on Kali.

## AI Assistance

- **Tool:** Claude (Anthropic), via Claude Code.
- **What it did:** set up the lab environment, assisted through code implementations, and drafted the answers.
- **What I did myself:** prompting, implementation, running the code, and taking screenshots from outputs.
