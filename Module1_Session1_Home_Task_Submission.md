# Module 1 · Session 1 — Home Task Submission

## Reading and Rewriting the Wire

**Name:** Yasser Mohamed Ismail

**Date:** 26 November 2026

> **Run environment.** Every run below was made as the user `yasser` in a GitHub Codespace (Ubuntu 24.04, Python 3.14) standing in for the Kali VM, in `~/cyberlabs/Module1-Network-Attacks-and-Defense/Session1` with its `.venv`. Prompts are shortened to `(.venv) $`. Every tool works on files generated locally; nothing is sent anywhere. See **AI Assistance** at the end.

---

# Pair 1: A Checksum Is Not a Signature

## Task 1: Forge a Source Address That Still Verifies

```python
#!/usr/bin/env python3
# @starter header_forger.py
"""header_forger.py — edit a header, then make the checksum agree with the lie.

A checksum is arithmetic over the bytes, so anyone who can change a field can
recompute it. This writes four versions of the reference frame:

  forged_ttl.bin     time to live lowered, checksum recomputed
  forged_sloppy.bin  source address rewritten, checksum NOT recomputed
  forged_spoof.bin   source address rewritten, checksum recomputed
  forged_length.bin  payload extended, total length left as it was

Then audit all four with packet_auditor.py and see which ones a defender can
actually catch.
"""
import struct


def ones_complement_sum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return total


def checksum(data):
    return ~ones_complement_sum(data) & 0xFFFF


def recompute(frame):
    """Zero the checksum field, sum the header, write the complement back."""
    frame = bytearray(frame)
    ihl = frame[14] & 0x0F
    header = bytes(frame[14:14 + ihl * 4])
    zeroed = header[:10] + b"\x00\x00" + header[12:]
    frame[24:26] = struct.pack("!H", checksum(zeroed))
    return bytes(frame)


def save(name, frame, note):
    with open(name, "wb") as fh:
        fh.write(frame)
    report(name, frame, note)


def report(name, frame, note):
    ihl = frame[14] & 0x0F
    print(f"[+] {name:<20} {len(frame):>3} bytes  ttl {frame[22]:>3}  "
          f"src {'.'.join(str(b) for b in frame[26:30])}  "
          f"len {struct.unpack('!H', frame[16:18])[0]:>3}  "
          f"cksum 0x{struct.unpack('!H', frame[24:26])[0]:04x}  "
          f"{'valid' if checksum(frame[14:14 + ihl * 4]) == 0 else 'INVALID'}  {note}")


def main():
    with open("ref_frame.bin", "rb") as fh:
        original = fh.read()
    report("ref_frame.bin", original, "the frame as captured")

    # 1. Lower the TTL, exactly as every router on the path does, and make the
    #    checksum agree. Nothing distinguishes this from legitimate forwarding.
    ttl = bytearray(original)
    ttl[22] = 63
    save("forged_ttl.bin", recompute(bytes(ttl)), "TTL rewritten, checksum fixed")

    # 2. Claim to be a different host — and forget the checksum. Careless.
    sloppy = bytearray(original)
    sloppy[26:30] = bytes([10, 0, 0, 99])
    save("forged_sloppy.bin", bytes(sloppy), "source spoofed, checksum stale")

    # 3. The same lie, told properly.
    save("forged_spoof.bin", recompute(bytes(sloppy)), "source spoofed, checksum recomputed")

    # 4. More payload than the header admits to carrying.
    longer = bytearray(original)
    longer[54:] = b"hello, plus a great many extra bytes the header never counted"
    save("forged_length.bin", bytes(longer), "payload extended, total length stale")

    print("\n[*] Three of these carry a header that verifies perfectly. Verifying is "
          "all a checksum does.")


if __name__ == "__main__":
    main()
```

```text
(.venv) $ python3 make_ref_frame.py
[+] ref_frame.bin        59 bytes
[+] ref_frame_padded.bin 60 bytes (padded to the 60-byte minimum)
[*] Read them with:  hexdump -C ref_frame.bin
(.venv) $ python3 header_forger.py
[+] ref_frame.bin         59 bytes  ttl  64  src 10.0.0.4  len  45  cksum 0x087d  valid  the frame as captured
[+] forged_ttl.bin        59 bytes  ttl  63  src 10.0.0.4  len  45  cksum 0x097d  valid  TTL rewritten, checksum fixed
[+] forged_sloppy.bin     59 bytes  ttl  64  src 10.0.0.99  len  45  cksum 0x087d  INVALID  source spoofed, checksum stale
[+] forged_spoof.bin      59 bytes  ttl  64  src 10.0.0.99  len  45  cksum 0x081e  valid  source spoofed, checksum recomputed
[+] forged_length.bin    115 bytes  ttl  64  src 10.0.0.4  len  45  cksum 0x087d  valid  payload extended, total length stale

[*] Three of these carry a header that verifies perfectly. Verifying is all a checksum does.
```

![ht1-forger](screenshots/ht1-forger.png)

## Task 2: Audit a Frame Against Its Own Headers

```python
#!/usr/bin/env python3
"""packet_auditor.py — check each frame against its own headers.

Usage:  python3 packet_auditor.py FRAME [FRAME ...]
"""
import struct
import sys

ETHERNET_MINIMUM = 60


def ones_complement_sum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
        total = (total & 0xFFFF) + (total >> 16)
    return total


def audit(frame):
    """Return the list of findings for one frame; empty means self-consistent."""
    findings = []
    if len(frame) < 34:
        return [f"frame of {len(frame)} bytes is too short for Ethernet + IPv4"]
    if struct.unpack("!H", frame[12:14])[0] != 0x0800:
        return ["EtherType is not IPv4: nothing to audit"]

    version = frame[14] >> 4
    ihl = frame[14] & 0x0F
    total_length = struct.unpack("!H", frame[16:18])[0]
    header_len = ihl * 4

    if version != 4:
        findings.append(f"version is {version}, not 4")
    if ihl < 5:
        findings.append(f"IHL is {ihl}, below the minimum of 5")
        return findings
    header = frame[14:14 + header_len]
    if len(header) < header_len:
        findings.append(f"IPv4 header claims {header_len} bytes, frame holds {len(header)}")
        return findings

    folded = ones_complement_sum(header)
    if (~folded & 0xFFFF) != 0:
        findings.append(f"IPv4 checksum fails: header sums to 0x{folded:04x}, not 0xffff "
                        "(edited or corrupted without being recomputed)")
    if total_length < header_len:
        findings.append(f"total length {total_length} is smaller than the {header_len}-byte header")

    end = 14 + total_length
    if end > len(frame):
        findings.append(f"total length claims {end} bytes of frame, only {len(frame)} captured")
    elif len(frame) > end:
        extra = len(frame) - end
        if len(frame) > ETHERNET_MINIMUM:
            findings.append(f"{extra} trailing bytes past the declared end ({end}) that "
                            f"padding to {ETHERNET_MINIMUM} bytes cannot explain")

    if frame[23] == 6:
        tcp = 14 + header_len
        if len(frame) < tcp + 13:
            findings.append("TCP header cut short")
        else:
            data_offset = frame[tcp + 12] >> 4
            if data_offset < 5:
                findings.append(f"TCP data offset is {data_offset}, below the minimum of 5")
            if total_length < header_len + data_offset * 4:
                findings.append(f"total length {total_length} leaves no room for the "
                                f"{data_offset * 4}-byte TCP header")
    return findings


def main():
    paths = sys.argv[1:]
    if not paths:
        sys.exit("usage: python3 packet_auditor.py FRAME [FRAME ...]")
    failed = 0
    for path in paths:
        with open(path, "rb") as fh:
            frame = fh.read()
        findings = audit(frame)
        if findings:
            failed += 1
            print(f"FAIL  {path} ({len(frame)} bytes)")
            for finding in findings:
                print(f"      - {finding}")
        else:
            print(f"PASS  {path} ({len(frame)} bytes)")
    print(f"\n[*] {len(paths)} frames audited: {len(paths) - failed} passed, {failed} failed.")
    print("[*] PASS means self-consistent, not honest: a forged field with a recomputed "
          "checksum passes every check a single frame allows.")


if __name__ == "__main__":
    main()
```

```text
(.venv) $ python3 packet_auditor.py ref_frame.bin forged_ttl.bin forged_sloppy.bin forged_spoof.bin forged_length.bin
PASS  ref_frame.bin (59 bytes)
PASS  forged_ttl.bin (59 bytes)
FAIL  forged_sloppy.bin (59 bytes)
      - IPv4 checksum fails: header sums to 0x005f, not 0xffff (edited or corrupted without being recomputed)
PASS  forged_spoof.bin (59 bytes)
FAIL  forged_length.bin (115 bytes)
      - 56 trailing bytes past the declared end (59) that padding to 60 bytes cannot explain

[*] 5 frames audited: 3 passed, 2 failed.
[*] PASS means self-consistent, not honest: a forged field with a recomputed checksum passes every check a single frame allows.
```

![ht2-auditor](screenshots/ht2-auditor.png)

### Pair 1 answers

| frame | verdict | why |
|---|---|---|
| `ref_frame.bin` | PASS | The honest original: the header sums to `0xffff`, and every length agrees with the 59 bytes captured. |
| `forged_ttl.bin` | PASS | The TTL was lowered and the checksum recomputed (`0x097d`), exactly what every router does when it forwards: nothing distinguishes it from legitimate forwarding. |
| `forged_sloppy.bin` | **FAIL** | The source was changed to `10.0.0.99` but the old checksum `0x087d` was kept, so the header no longer sums to `0xffff` (it sums to `0x005f`). |
| `forged_spoof.bin` | **PASS** | The same spoof with the checksum recomputed (`0x081e`): every arithmetic and length check passes. |
| `forged_length.bin` | **FAIL** | The frame is 115 bytes while the header claims it ends at byte 59; 56 trailing bytes cannot be Ethernet padding, since padding only fills a frame up to 60 bytes. |

- **What a checksum proves:** only that the header was not corrupted in transit. It is arithmetic over the bytes, with no key, so anyone who can change a field can recompute it, which `header_forger.py` does in three lines.
- **Why the auditor passes `forged_spoof.bin`:** it is self-consistent. Nothing inside one frame says which host really sent it; catching the spoof needs context the frame does not carry, such as which MAC/IP pairs really live on this link. Passing means self-consistent, not honest.

---

# Pair 2: Plaintext Travels as Plaintext

## Task 3: Read the Payloads Out of a Capture

```python
#!/usr/bin/env python3
# @starter payload_harvester.py
"""payload_harvester.py — read every application payload out of a capture.

Walk the capture slot by slot, follow the chain each frame declares
(EtherType -> protocol -> ports), carve the payload out at the offsets the
headers give, and print whatever the application put there. No decryption, no
cleverness: plaintext travels as plaintext, and this is all it takes to read it.

Usage:  python3 payload_harvester.py [capture.bin]
"""
import base64
import struct
import sys

SLOT = 128
PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}
INTERESTING = (b"USER ", b"PASS ", b"Authorization:", b"password", b"login")


def ipv4(raw):
    return ".".join(str(b) for b in raw)


def carve(s):
    """Return (summary, payload) for one slot, or (summary, None) if not IPv4."""
    ethertype = struct.unpack("!H", s[12:14])[0]
    if ethertype != 0x0800:
        return f"EtherType 0x{ethertype:04x} — not IPv4", None

    ihl = s[14] & 0x0F
    total_length = struct.unpack("!H", s[16:18])[0]
    proto = s[23]
    src, dst = ipv4(s[26:30]), ipv4(s[30:34])
    transport = 14 + ihl * 4

    if proto == 6:
        start = transport + (s[transport + 12] >> 4) * 4
    elif proto == 17:
        start = transport + 8
    else:
        return f"protocol {proto} — no ports to read", None
    src_port, dst_port = struct.unpack("!HH", s[transport:transport + 4])

    end = 14 + total_length
    summary = f"{src}:{src_port} -> {dst}:{dst_port}  {PROTOCOLS[proto]}"
    return summary, s[start:end]


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "lab_capture.bin"
    with open(path, "rb") as fh:
        blob = fh.read()

    for n in range(len(blob) // SLOT):
        summary, payload = carve(blob[n * SLOT:(n + 1) * SLOT])
        print(f"\n[slot {n}] {summary}")
        if payload is None:
            continue
        for line in payload.splitlines() or [b""]:
            shown = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in line)
            print(f"    | {shown}")

        for marker in INTERESTING:
            if marker in payload:
                print(f"    [!] contains {marker.decode().strip()!r} — in the clear")

        # HTTP Basic authentication is not encryption; it is base64 of user:pass.
        if b"Authorization: Basic " in payload:
            token = payload.split(b"Authorization: Basic ")[1].split(b"\r\n")[0]
            print(f"    [!] decoded credentials: "
                  f"{base64.b64decode(token).decode()!r}")

    print("\n[*] Every byte above came off the wire exactly as the application sent "
          "it. Reading it took the headers, and nothing else.")


if __name__ == "__main__":
    main()
```

```text
(.venv) $ python3 make_lab_capture.py
[+] lab_capture.bin  640 bytes = 5 slots x 128
    slot 0: 66-byte frame
    slot 1: 73-byte frame
    slot 2: 116-byte frame
    slot 3: 75-byte frame
    slot 4: 91-byte frame
(.venv) $ python3 payload_harvester.py

[slot 0] 10.0.0.4:50101 -> 10.0.0.9:21  TCP
    | USER admin
    [!] contains 'USER' — in the clear

[slot 1] 10.0.0.4:50101 -> 10.0.0.9:21  TCP
    | PASS Sup3rS3cr3t!
    [!] contains 'PASS' — in the clear

[slot 2] 10.0.0.4:50102 -> 10.0.0.9:80  TCP
    | GET /admin HTTP/1.1
    | Authorization: Basic YWRtaW46czNjcjN0
    | 
    [!] contains 'Authorization:' — in the clear
    [!] decoded credentials: 'admin:s3cr3t'

[slot 3] 10.0.0.4:50103 -> 10.0.0.53:53  UDP
    | *............vault.lab.local.....

[slot 4] 10.0.0.4:50104 -> 10.0.0.9:443  TCP
    | .... ...x..L.c......n..?.%.h...*..HA.

[*] Every byte above came off the wire exactly as the application sent it. Reading it took the headers, and nothing else.
```

![ht3-harvester](screenshots/ht3-harvester.png)

## Task 4: Report the Exposed Conversations

```python
#!/usr/bin/env python3
"""exposure_report.py — rank the conversations in a capture by what they expose.

Usage:  python3 exposure_report.py [capture.bin]
"""
import struct
import sys

SLOT = 128
PROTOCOLS = {6: "TCP", 17: "UDP"}
MARKERS = (b"USER ", b"PASS ", b"Authorization: Basic ", b"password")
PRINTABLE = set(range(0x20, 0x7F)) | {0x09, 0x0A, 0x0D}


def ipv4(raw):
    return ".".join(str(b) for b in raw)


def carve(s):
    """Same boundary arithmetic as the harvester: (src, dst, dport, proto, payload) or None."""
    if struct.unpack("!H", s[12:14])[0] != 0x0800:
        return None
    ihl = s[14] & 0x0F
    total_length = struct.unpack("!H", s[16:18])[0]
    proto = s[23]
    transport = 14 + ihl * 4
    if proto == 6:
        start = transport + (s[transport + 12] >> 4) * 4
    elif proto == 17:
        start = transport + 8
    else:
        return None
    _, dst_port = struct.unpack("!HH", s[transport:transport + 4])
    return ipv4(s[26:30]), ipv4(s[30:34]), dst_port, proto, s[start:14 + total_length]


def longest_printable_run(payload):
    best = run = 0
    for b in payload:
        run = run + 1 if b in PRINTABLE else 0
        best = max(best, run)
    return best


def classify(payload):
    share = sum(b in PRINTABLE for b in payload) / len(payload) if payload else 0.0
    if share > 0.90:
        return share, "CLEARTEXT"
    if longest_printable_run(payload) >= 4:
        return share, "PARTIAL"
    return share, "opaque"


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "lab_capture.bin"
    with open(path, "rb") as fh:
        blob = fh.read()

    print(f"{'conversation':<30} {'proto':<5} {'size':>5} {'print%':>7}  {'verdict':<9}  finding")
    print("-" * 90)
    readable = opaque = 0
    credential_ports = []
    for n in range(len(blob) // SLOT):
        carved = carve(blob[n * SLOT:(n + 1) * SLOT])
        if carved is None:
            continue
        src, dst, port, proto, payload = carved
        share, verdict = classify(payload)
        found = [m.decode().strip() for m in MARKERS if m in payload]
        finding = f"CREDENTIAL in the clear ({', '.join(found)})" if found else ""
        if found:
            credential_ports.append(port)
        if verdict == "opaque":
            opaque += 1
        else:
            readable += 1
        print(f"{src + ' -> ' + dst + ':' + str(port):<30} {PROTOCOLS[proto]:<5} {len(payload):>5} "
              f"{share * 100:>6.1f}%  {verdict:<9}  {finding}")

    print("\nSummary")
    print(f"  {readable} conversations gave up something readable (CLEARTEXT or PARTIAL)")
    print(f"  {len(credential_ports)} carried credentials in the clear, on ports "
          f"{', '.join(str(p) for p in credential_ports) or 'none'}")
    print(f"  {opaque} resisted the tool — only traffic encrypted before it was sent does; "
          "parsing more carefully never protects anything, encrypting does")


if __name__ == "__main__":
    main()
```

**The report, then `strings -n 4 lab_capture.bin` for comparison:**

```text
(.venv) $ python3 exposure_report.py
conversation                   proto  size  print%  verdict    finding
------------------------------------------------------------------------------------------
10.0.0.4 -> 10.0.0.9:21        TCP      12  100.0%  CLEARTEXT  CREDENTIAL in the clear (USER)
10.0.0.4 -> 10.0.0.9:21        TCP      19  100.0%  CLEARTEXT  CREDENTIAL in the clear (PASS)
10.0.0.4 -> 10.0.0.9:80        TCP      62  100.0%  CLEARTEXT  CREDENTIAL in the clear (Authorization: Basic)
10.0.0.4 -> 10.0.0.53:53       UDP      33   42.4%  PARTIAL    
10.0.0.4 -> 10.0.0.9:443       TCP      37   29.7%  opaque     

Summary
  4 conversations gave up something readable (CLEARTEXT or PARTIAL)
  3 carried credentials in the clear, on ports 21, 21, 80
  1 resisted the tool — only traffic encrypted before it was sent does; parsing more carefully never protects anything, encrypting does
(.venv) $ strings -n 4 lab_capture.bin
USER admin
PASS Sup3rS3cr3t!
GET /admin HTTP/1.1
Authorization: Basic YWRtaW46czNjcjN0
vault
local
```

![ht4-exposure](screenshots/ht4-exposure.png)

### Pair 2 answers

| conversation | verdict | note |
|---|---|---|
| `:21` FTP (USER) | CLEARTEXT | 100% printable; the account name `admin` in the clear. |
| `:21` FTP (PASS) | CLEARTEXT | 100% printable; the password `Sup3rS3cr3t!` in the clear. |
| `:80` HTTP | CLEARTEXT | 100% printable; `Authorization: Basic` is base64 of `admin:s3cr3t`, an encoding, not encryption. |
| `:53` DNS | PARTIAL | Only 42.4% printable, but the runs `vault` and `local` leak the hostname `vault.lab.local` it looked up. |
| `:443` TLS | opaque | 29.7% printable and no run of 4: it was encrypted before it was sent. |

- Every string `strings -n 4` printed is accounted for: `USER admin` and `PASS Sup3rS3cr3t!` (port 21), the `GET` line and the `Authorization` header (port 80), `vault` and `local` (port 53). The report adds what `strings` cannot: which conversation and which port each string came from.
- Only one conversation resisted both tools, the TLS one, because its data was encrypted before it left the host. The fix for the other four is never more careful parsing: it is encrypting them (FTPS/SFTP, HTTPS, DNS over TLS/HTTPS).

---

## Anything that failed

- Nothing failed in the final runs. All five header-forger rows and the harvester's output match the guide's expected output line for line.

## AI Assistance

- **Tool:** Claude (Anthropic), via Claude Code.
- **What it did:** set up the lab environment, assisted through code implementations, and drafted the answers.
- **What I did myself:** prompting, implementation, running the code, and taking screenshots from outputs.
