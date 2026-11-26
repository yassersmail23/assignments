# Module 0 · Session 5 — Home Task Submission

## Checking Connections Against a Watchlist

**Name:** Yasser Mohamed Ismail

**Date:** 26 November 2026

> **Run environment.** Every run below was made as the user `yasser` in a GitHub Codespace (Ubuntu 24.04) standing in for the Kali VM, using the operating system's own `python3` (`/usr/bin/python3`, Python 3.12, Debian-packaged and "externally managed" like Kali's), in `~/session5` with its `.venv` active. Prompts are shortened to `(.venv) $`. See **AI Assistance** at the end.

---

## Task 1: Build the Watchlist Checker

### Step 1: the data

```text
(.venv) $ python3 make_watch_data.py
wrote connections.log and watchlist.bin
```

### Step 2: `watchlib.py`

```python
# @starter watchlib.py
"""watchlib.py: read a binary watchlist and parse connection log lines"""
import ipaddress


def read_watchlist(path):
    """Return the set of addresses stored in path, 4 bytes each."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        raise SystemExit(f"{path} not found")
    if len(data) % 4 != 0:
        raise SystemExit(f"{path}: {len(data)} bytes, not 4 per address")
    watched = set()
    for start in range(0, len(data), 4):
        a, b, c, d = data[start:start + 4]
        watched.add(ipaddress.ip_address(f"{a}.{b}.{c}.{d}"))
    return watched


def parse_line(line):
    """Return (time, action, host, port) from one line, or raise ValueError."""
    time, action, host, port = line.split()
    host = ipaddress.ip_address(host)
    port = int(port)
    if not 0 <= port <= 65535:
        raise ValueError(f"port out of range: {port}")
    return time, action, host, port
```

### Step 3: `watchlist.py`

```python
#!/usr/bin/env python3
# @starter watchlist.py
"""watchlist.py: report the connections whose host is on a watchlist"""
import argparse

import watchlib


def main():
    parser = argparse.ArgumentParser(
        description="Report the log lines whose host is on the watchlist.")
    parser.add_argument("log", help="the connection log to check")
    parser.add_argument("--watchlist", default="watchlist.bin",
                        help="the binary watchlist (default: watchlist.bin)")
    parser.add_argument("--out", default="report.txt",
                        help="where to write the report (default: report.txt)")
    args = parser.parse_args()

    watched = watchlib.read_watchlist(args.watchlist)
    try:
        with open(args.log) as f:
            text = f.read()
    except FileNotFoundError:
        raise SystemExit(f"{args.log} not found")

    hits = {}
    lines = []
    skipped = 0
    for line in text.splitlines():
        try:
            time, action, host, port = watchlib.parse_line(line)
        except ValueError:
            skipped = skipped + 1
            continue
        if host in watched:
            hits[host] = hits.get(host, 0) + 1
            lines.append(f"{time} {action:5} {host}:{port}")

    with open(args.out, "w") as out:
        out.write(f"Watchlist report for {args.log}\n")
        for report_line in lines:
            out.write(report_line + "\n")
        out.write("Connections per watched host:\n")
        for host, count in hits.items():
            out.write(f"  {host}  {count}\n")
    print(f"{len(watched)} watched, {len(lines)} matches, {skipped} skipped")
    print(f"report written to {args.out}")


if __name__ == "__main__":
    main()
```

### Step 4: runs

**Execute bit and help:**

```text
(.venv) $ ./watchlist.py connections.log
bash: ./watchlist.py: Permission denied
(.venv) $ chmod +x watchlist.py
(.venv) $ ./watchlist.py -h
usage: watchlist.py [-h] [--watchlist WATCHLIST] [--out OUT] log

Report the log lines whose host is on the watchlist.

positional arguments:
  log                   the connection log to check

options:
  -h, --help            show this help message and exit
  --watchlist WATCHLIST
                        the binary watchlist (default: watchlist.bin)
  --out OUT             where to write the report (default: report.txt)
```

**The check and the report:**

```text
(.venv) $ ./watchlist.py connections.log
3 watched, 4 matches, 4 skipped
report written to report.txt
(.venv) $ cat report.txt
Watchlist report for connections.log
09:14:20 DENY  10.0.0.23:3389
09:15:33 DENY  10.0.0.23:445
09:15:52 ALLOW 192.168.1.10:22
09:16:45 ALLOW 10.0.0.23:443
Connections per watched host:
  10.0.0.23  3
  192.168.1.10  1
```

**The same report under another name:**

```text
(.venv) $ ./watchlist.py connections.log --out hits.txt
3 watched, 4 matches, 4 skipped
report written to hits.txt
(.venv) $ diff report.txt hits.txt && echo same
same
```

**The three failing runs, with `echo $?`:**

```text
(.venv) $ ./watchlist.py
usage: watchlist.py [-h] [--watchlist WATCHLIST] [--out OUT] log
watchlist.py: error: the following arguments are required: log
(.venv) $ echo $?
2
(.venv) $ ./watchlist.py missing.log
missing.log not found
(.venv) $ echo $?
1
(.venv) $ head -c 6 watchlist.bin > cut.bin
(.venv) $ ./watchlist.py connections.log --watchlist cut.bin
cut.bin: 6 bytes, not 4 per address
(.venv) $ echo $?
1
```

**Screenshot (`task1-watchlist.png`):**

![task1-watchlist](screenshots/task1-watchlist.png)

**Notes for the Task 1 questions**

- `3 watched`: `watchlist.bin` is 12 bytes, three 4-byte addresses (`10.0.0.23`, `192.168.1.10`, `10.0.0.99`), read with `"rb"` and turned into `ipaddress` objects so they compare equal to the parsed hosts.
- `4 skipped`: `10.0.0.300` (not an address), `http` (not a number), the line with no port (three fields, not four), and `99999` (out of range). Each one raises `ValueError` inside `parse_line`, so one `except ValueError` in the loop handles all four.
- `4 matches`: three lines for `10.0.0.23` and one for `192.168.1.10`; `10.0.0.99` never appears in the log, so it has no row. `{action:5}` pads `DENY` to five characters, so the hosts line up.
- Exit statuses: **2** when argparse rejects the command line (no `log`), **1** from `raise SystemExit(...)` for a missing log and for a 6-byte watchlist (`6 % 4 != 0`).

---

## Anything that failed

- Nothing failed in the final runs. The first `./watchlist.py` failed with `Permission denied` as the guide expects, until `chmod +x`.

## AI Assistance

- **Tool:** Claude (Anthropic), via Claude Code.
- **What it did:** set up the lab environment, assisted through code implementations, and drafted the answers.
- **What I did myself:** prompting, implementation, running the code, and taking screenshots from outputs.
