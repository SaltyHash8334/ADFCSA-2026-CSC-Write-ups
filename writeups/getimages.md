# GET /images/ — pinning the moment a file left the wire, in UTC

| | |
|---|---|
| **Competition** | ADF CSA Cyber Skills Challenge 2026 (CSC) |
| **Mission** | The First Broadcast |
| **Category** | Traffic Analysis (TA) |
| **Difficulty** | Advanced Beginner · 80 pts |
| **Target** | PCAP file (`file.pcap`) — 118 packets, HTTP on TCP/8000 |
| **Flag** | `FLAG{27/11/2023}` |

![Challenge brief](../assets/getimages.png)

## TL;DR

A 118-packet, 14-second capture contained nothing but plain HTTP on TCP/8000
(`SimpleHTTP/0.6 Python/3.11.2`). Two of the ten HTTP packets were `GET /flag.png` requests — one
from a Chrome browser, one from `wget` — each answered `200 OK` with a 301,131-byte PNG. Both
requests occurred on **27 November 2023** in UTC (04:51:32Z and 04:51:38Z). The challenge asks for
the UTC date of the `GET /flag.png`, so the answer is `FLAG{27/11/2023}` — with the in-image text
`FLAG{PN6PROWL3RFORFL4G}` being a deliberate decoy.

## The brief

> When The Broadcaster's attacks began rolling through the country's networks after the first 6pm
> hijack, the taskforce started capturing everything it could off the wire, and one of those
> captures has now landed on your desk. ANCHOR wants the traffic read closely: somewhere inside it
> a file was pulled that should never have moved, and Operation Cyber Muster needs the exact moment
> it happened pinned down. Can you tell us what date (xx/xx/xxxx - Day/Month/Year) in UTC the
> GET /flag.png command was executed? Attachment: the PCAP file for investigation.

**Flag format:** `FLAG{31/12/2022}` · **Skills:** PCAP analysis, HTTP forensics, timestamp/timezone handling

## What we were looking at

| Item | Detail |
|---|---|
| Target | `file.pcap` — a 118-packet, 14.15 s capture |
| Service | `SimpleHTTP/0.6 Python/3.11.2` on TCP/8000 (`192.168.201.133`) |
| Supplied artefacts | The PCAP file only |
| Credentials | n/a |

The capture is small enough to reason about exhaustively — no sampling needed. The server is a
Python `http.server` with no access control, so any client on the LAN could `GET /flag.png` and
receive the 301 KB image. Our job was not to find hidden traffic but to pin down, in UTC, the exact
date the file was pulled, and to resist two traps: an in-image decoy flag and a timezone conversion
that shifts the answer by a day.

For a capture this small, the right method is total enumeration rather than sampling: list every
frame, every TCP stream and every HTTP transaction, then reconcile the whole picture before drawing
a conclusion. The question's traps are not a hidden protocol or an encrypted channel — the protocol
hierarchy shows only HTTP and PNG — but a timezone conversion and a decoy flag. Both are defeated by
the same discipline: treat the capture's own UTC epoch as the sole authority, and treat any
`FLAG{...}` string that does not match the stated answer format as noise rather than a clue.

## Reconnaissance

1. Establish scope.

```text
capinfos file.pcap
  Packets: 118   Duration: 14.15 s
  First: 2023-11-27 04:51:24Z   Last: 2023-11-27 04:51:38Z
  SHA256: 17a378a20db0a3e72121553abf12bafa5661ed23cf09027b228fde612efc4a37
```

**Read:** the whole conversation spans 14 seconds on a single day.

2. Confirm the protocol mix.

```text
tshark -r file.pcap -q -z io,phs
  frame -> eth -> ip -> tcp -> http (10 frames)
                              -> png (2 frames)
```

**Read:** only HTTP/PNG — no DNS or other protocol to chase.

3. Enumerate every HTTP transaction.

```text
tshark -r file.pcap -Y http -T fields -e frame.number -e frame.time_utc \
  -e ip.src -e ip.dst -e http.request.method -e http.request.uri -e http.response.code
```

```
4    2023-11-27T04:51:24.263043Z  192.168.201.134 -> 192.168.201.133  GET /            (304)
14   2023-11-27T04:51:27.085403Z  192.168.201.134 -> 192.168.201.133  GET /contact     (304)
24   2023-11-27T04:51:28.610228Z  192.168.201.134 -> 192.168.201.133  GET /about       (304)
34   2023-11-27T04:51:32.648850Z  192.168.201.134 -> 192.168.201.133  GET /flag.png    (200 OK)
76   2023-11-27T04:51:38.409177Z  192.168.201.134 -> 192.168.201.133  GET /flag.png    (200 OK)
```

**Read:** five requests total — three cached page loads, then `GET /flag.png` twice, 6 seconds apart.

## The investigation

### Hypothesis 1 — the two `GET /flag.png` requests are a retransmission

Two identical-looking requests six seconds apart could be a retransmission or two different clients.
Checking `tcp.stream` and `User-Agent` settled it: stream 3 is `Chrome/117.0.0.0`, stream 4 is
`Wget/1.21.4`. They are two different retrievals.

### Hypothesis 2 — the pulls are byte-identical

Exporting HTTP objects produced two PNGs with the same MD5
(`2c06ebd2faa329e69593a0aec5a7cc73`), confirming a preview plus a command-line pull rather than a
corrupted transfer. The second pull is the `wget` retrieval — the "command" the taskforce asked
about; the browser request six seconds earlier is the attacker previewing the same object.

### Hypothesis 3 — the pcap clock is authoritative for "in UTC"

The question deliberately says "in UTC". Three independent sources agreed on the date: the pcap
global header (`thiszone = 0`, so epoch → UTC conversion is literal), the PNG `tEXt` chunks
(`2023-11-27T04:43:02+00:00`), and the TCP timestamp options advancing consistently. The one
outlier — the server's HTTP `Date:` header (`Mon, 27 Nov 2023 14:47:39 GMT`) — is ~9 h 56 m ahead,
a drifted server RTC, not a different day.

### Hypothesis 4 — the "command" is the wget pull, not the browser

The brief asks for the moment "the GET /flag.png command was executed". That phrasing names a
*command*, and the capture contains exactly one command-line retrieval: the `Wget/1.21.4` request in
stream 4. The Chrome request six seconds earlier is the attacker previewing the same object in a
browser before committing to the pull. Both fall on 27 November 2023, so the distinction does not
change the date, but pinning it down matters for the story: the exfiltration event is the `wget`
request at 04:51:38Z, not the browser preview at 04:51:32Z.

## What didn't work

| Attempt | Result | What it ruled out |
|---|---|---|
| Read the flag from the PNG caption | `FLAG{PN6PROWL3RFORFL4G}` (a Boromir meme) | In-image text is a decoy; the flag format is a date |
| Trust the server's `Date:` header | ~10 h ahead of the pcap clock | A drifted RTC, not the authoritative time |
| Read frame times in local (US) time | 04:51 UTC → 26/11/2023 in Pacific/Hawaii | The day shifts if the "in UTC" wording is ignored |
| Assume the duplicate `GET` is a retransmission | Two distinct User-Agents | A preview (Chrome) + a pull (wget), not corruption |

The pattern: every wrong answer came from trusting a source other than the pcap's own UTC epoch.
What finally changed our approach was treating "in UTC" as an instruction to read `frame.time_utc`
and verify `thiszone = 0` in the file header, rather than relying on the server clock or the
analyst's local renderer.

## The breakthrough

The decisive observation was the timezone trap, made explicit by the question's wording. 04:51 UTC
renders as **26/11/2023 20:51** in US Pacific and **26/11/2023 18:51** in Hawaii — an analyst
reading Wireshark on a US-configured machine and ignoring "in UTC" would answer 26/11/2023. The
question supplies an example format (`FLAG{31/12/2022}`) and says UTC precisely to force the
conversion, so the correct reading is `frame.time_utc` — 27/11/2023.

## Exploitation

```bash
# 1. Timeline of the HTTP conversation in UTC
tshark -r file.pcap -Y http -T fields -e frame.number -e frame.time_utc \
       -e http.request.method -e http.request.uri -e http.user_agent -e http.response.code

# 2. Extract the transferred object(s) and confirm both pulls are identical
tshark -r file.pcap --export-objects http,/tmp/httpobj -q
md5sum /tmp/httpobj/*.png
# 2c06ebd2faa329e69593a0aec5a7cc73  flag.png
# 2c06ebd2faa329e69593a0aec5a7cc73  flag(1).png

# 3. Inspect the PNG metadata (independent confirmation of the timeline)
exiftool /tmp/httpobj/flag.png
#   Datecreate / Datemodify / Datetimestamp : 2023-11-27T04:43:02+00:00

# 4. Verify the pcap's own timezone field (no sneaky offset in the file header)
python3 -c "import struct;print(struct.unpack('<IHHiIII',open('file.pcap','rb').read(24)))"
# thiszone = 0  -> frame timestamps are true UTC epoch values
```

## Capturing the flag

```text
FLAG{27/11/2023}
```

We validated it by cross-checking three independent sources that all land on 27/11/2023: the pcap
epoch with `thiszone = 0`, the PNG `tEXt` timestamps, and the consistent TCP timestamp advancement.
The flag matches the brief's `FLAG{xx/xx/xxxx}` (Day/Month/Year) format.

## How we solved it — reasoning

- **Scope first.** With 118 packets and one protocol, the whole conversation can be reasoned about
  exhaustively.
- **Enumerate every HTTP transaction, not just the interesting one.** Five `GET`s — three 304s
  (browser cache warm-up) then `/flag.png` twice — tells the narrative: browse the site, then grab
  the target file.
- **Resolve the duplicate by identity, not by assumption.** `tcp.stream` and `User-Agent` separate
  the Chrome preview from the `wget` pull; identical MD5s confirm both are the same object.
- **Pin the moment in UTC, and cross-check because "in UTC" was called out explicitly.** Three
  independent sources agree; the server `Date:` header is the only dissenter and is a known RTC
  drift.
- **Reject the decoy flag.** The image carries `FLAG{PN6PROWL3RFORFL4G}`, but the question asks for
  a date and states a date format, so the meme text is a lure.

The narrative value is in the ordering. Three 304 Not Modified responses show a browser revisiting
cached pages, then two identical 200 OK responses for the same 301,131-byte PNG show the same client
graduating from browsing to extraction. The six-second gap between the Chrome pull and the `wget`
pull is the time it took the operator to switch from pointing-and-clicking to a command line — a
classic exfiltration signature. Had we only looked at the first `GET /flag.png` we would have
recorded 04:51:32Z; the second request confirms the file moved at least twice and that both movements
happened on the same UTC day, which is what the question actually asks us to pin down.

## Traps and gotchas

- **The in-image flag is a decoy.** The Boromir meme caption is not the answer; the format is a date.
- **The server `Date:` header is off by ~10 h.** A drifted RTC can put a lazy analyst a whole day
  out if trusted over the pcap epoch.
- **Local-time rendering shifts the day.** Wireshark shows frame times in the analyst's timezone;
  reading `frame.time_utc` avoids the 26/11 vs 27/11 trap.
- **Two `GET`s are not one retransmission.** Check `tcp.stream` and `User-Agent` before collapsing
  duplicates.
- **Exported objects are byte-identical but the requests are not.** The same MD5 across two objects
  proves content identity, not request identity; keep the two `GET`s separate or you lose the
  preview-vs-pull distinction.
- **`capinfos` First/Last fields are annotated, the frames are raw epoch.** Verify `thiszone` in the
  header before trusting any renderer; a non-zero `thiszone` would silently offset every timestamp.

## Defending against this

- **Put access control in front of sensitive static files.** `python -m http.server` serves the
  whole directory to anyone on the LAN; `flag.png` should require authentication or not be served
  at all.
- **Log and monitor for bulk retrieval of sensitive objects**, including by non-browser user agents
  (`wget`, `curl`) — that fingerprint is exactly what surfaced the command-line pull here.
- **Keep server clocks disciplined** (NTP) so that `Date:` headers and file timestamps cannot
  mislead an investigation.
- **Store captures with their UTC epoch intact** and document the timezone, so analysts never
  re-derive the timeline from a local renderer.
- **Restrict the web root to non-sensitive content.** `flag.png` on a LAN-reachable `http.server` is
  the exfiltrated file; secrets have no business sitting next to a directory listing.
- **Instrument non-browser user agents.** A `wget` pulling a known-sensitive path is a high-signal
  detection rule, and it is exactly the fingerprint that flagged the command-line retrieval here.
- **Keep capture-to-evidence provenance.** Hash the PCAP on receipt and record the capture
  timezone, so a later analyst never has to reconstruct either from the file alone.

## Appendix — request fingerprints

| Frame | TCP stream | Client | User-Agent | Result |
|---|---|---|---|---|
| 34 | 3 | 192.168.201.134 | `Mozilla/5.0 ... Chrome/117.0.0.0 Safari/537.36` | 200 OK, 301131 bytes |
| 76 | 4 | 192.168.201.134 | `Wget/1.21.4` | 200 OK, 301131 bytes |

Two independent clocks had to be reconciled before the date was final. The pcap epoch (with
`thiszone = 0`) put the pulls at 04:51Z on 27 November; the PNG's own `tEXt` timestamp said the file
was created at 04:43:02Z on the same day, about nine minutes earlier — consistent with a file
written, then served and pulled minutes later. The server's `Date:` header disagreed by roughly ten
hours, but a header is set from the server's real-time clock, and a ten-hour RTC drift does not move
a UTC epoch. The lesson generalises: when timestamps disagree, the file's own bytes and the capture
header outrank a remote server's clock.

## Tags

`pcap`, `network-forensics`, `http`, `tshark`, `utc`, `timezone-trap`, `wget`, `dfir`

---

*Evidence provenance: this write-up reconstructs the engagement on the original CSC challenge,
which expired at the end of the event; transcripts are the ones captured during the solve. The
challenge has since been re-published on the ADFCSA 2026 Write-Ups board, and the portal brief
screenshot was captured from that board.*
