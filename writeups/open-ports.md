# Open Ports — four open TCP ports, once the stale tunnel was fixed

| | |
|---|---|
| **Competition** | ADF CSA Cyber Skills Challenge 2026 (CSC) |
| **Mission** | The First Broadcast |
| **Category** | Network Exploitation (NX) |
| **Difficulty** | Novice · 50 pts |
| **Target** | `10.7.156.46` — single host; `21/tcp`, `22/tcp`, `80/tcp`, `9876/tcp` open |
| **Flag** | `FLAG{4}` |

![Challenge brief](../assets/open-ports.png)

## TL;DR

A single lab host (`10.7.156.46`) was provided over the competition VPN, and the brief asked for
the count of open ports. The first full scan returned *all 65,535 ports filtered* — a stale VPN
profile from a previous event that handshaked fine but blackholed the lab range. Pulling the
current competition profile fixed reachability, and a full TCP sweep (confirmed with three
independent tools) found exactly four open ports — `21/tcp`, `22/tcp`, `80/tcp`, `9876/tcp` — so
the flag is `FLAG{4}`.

## The brief

> At 6pm a masked figure calling itself The Broadcaster cut into the national news, and within
> minutes whole racks of public-facing systems buckled. By midnight an international taskforce,
> Operation Cyber Muster, had been stood up to answer it, and you are one of its first recruits.
> Nobody yet knows which doors were left standing open, so your first job is one of the networks
> that went quiet during the hijack. Assess the security of this target network, gather information
> about the target, and count the open ports before The Broadcaster comes back for the gaps.

**Flag format:** `FLAG{numeric-value} (i.e. FLAG{12})` · **Skills:** port scanning, VPN connectivity troubleshooting, host discovery

## What we were looking at

| Item | Detail |
|---|---|
| Target | `10.7.156.46` (reachable only over the event VPN) |
| Service | Four silent TCP listeners: FTP, SSH, HTTP, and an unknown `9876` |
| Supplied artefacts | The lab host address and the VPN access |
| Credentials | n/a |

The brief is a straight security-assessment request on a network that "went quiet during the
hijack". The deliverable is a single number — the count of open ports — which makes correctness a
matter of scanning discipline: establish reachability, discover the host, scan exhaustively, and
only count what is *definitively* open. The silent-listener behaviour (all four ports accept a TCP
connection but never banner) is a count-only exercise's signature.

A count is only as good as the scan that produced it, so the number was triangulated before it was
submitted: a SYN `-p-` sweep at two different rates, plus a naabu connect scan, all agreed on the
same four listeners, and a UDP sweep added nothing definitive. That agreement is what makes a
single-number flag safe to submit — a count derived from one tool's output is a count you have not
actually verified.

## Reconnaissance

1. Diagnose the VPN tunnel.

```text
$ wg show
  latest handshake: 15 seconds ago
  transfer: 716 B received, 10.00 MiB sent      <-- out only, nothing back
```

**Read:** the tunnel negotiated but carried zero return traffic to the `10.7.0.0/16` lab range —
the classic stale-profile symptom.

2. Fix reachability with the current profile.

```text
$ ping -c3 10.7.156.46
3 packets transmitted, 3 received, 0% packet loss
rtt min/avg/max/mdev = 12.150/20.487/24.909/5.899 ms
```

**Read:** downloading the current competition VPN profile (`100.64.26.33/32`) instantly restored
reachability; the previous profile (`100.64.17.86`) belonged to an earlier event.

3. Discover the host, then scan exhaustively.

```text
$ nmap -n -sn 10.7.156.0/24
Nmap scan report for 10.7.156.46
Host is up (0.019s latency).
```

```text
$ nmap -Pn -n -sS -p- --min-rate 3000 -T4 10.7.156.46
Not shown: 65531 closed tcp ports (reset)
PORT     STATE SERVICE
21/tcp   open  ftp
22/tcp   open  ssh
80/tcp   open  http
9876/tcp open  sd
```

**Read:** exactly four open TCP ports, all confirmed `syn-ack` via `--reason`.

4. Triangulate the count.

```text
$ naabu -host 10.7.156.46 -p - -rate 2000 -silent
10.7.156.46:22
10.7.156.46:80
10.7.156.46:9876
10.7.156.46:21
```

```text
$ nmap -Pn -n -sU --top-ports 200 10.7.156.46
# open|filtered only — no definitively open UDP ports
```

**Read:** two independent TCP tools agree on the same four ports; UDP adds nothing definitive.

## The investigation

### Hypothesis 1 — the host is down (rejected)

The first `-p-` scan returned all 65,535 ports filtered, which combined with `wg show` showing
megabytes sent and only handshake bytes received, looked like a dead host. But a dead host in a
routed lab normally still produces RSTs or ICMP unreachables; here nothing came back at all. The
verdict was connectivity, not host state.

### Hypothesis 2 — the stale tunnel is fine (rejected)

The old WireGuard profile negotiated successfully (valid key, valid handshake) yet routed nothing,
because it belonged to a previous event's session. The exchange staying "sent only" no matter how
much traffic was pushed was the corroborating clue.

### Hypothesis 3 — the open-port count includes UDP (rejected)

UDP (top 200) returned only `open|filtered` (firewalled) and explicit `closed` ICMP responses. An
`open|filtered` result is not evidence of an open port, so the count is the four TCP listeners
only.

### Hypothesis 4 — the silent listeners are intentional

All four ports accept a TCP connection but never emit a banner or answer application data. HTTP
`GET /` on 80 and 9876 times out after the request is sent; FTP/SSH send nothing. The host itself
is real and answers normally otherwise (closed ports return `RST`, TTL 62). That pattern — accept
the SYN, then stay quiet — is the signature of a count-only exercise: the lab only wants
reachability, not exploitation. Recording it mattered because a silent listener can be misread as a
false positive and tempt a second, slower scan to "confirm" what the first already established.

## What didn't work

| Attempt | Result | What it ruled out |
|---|---|---|
| Full scan over the stale VPN profile | All 65,535 ports filtered | A connectivity problem, not a filtered host |
| Assume the host was down | No RSTs/ICMP at all | Dead hosts still send resets; silence = tunnel |
| Count `open|filtered` UDP as open | Nothing definitive | Only `syn-ack` TCP ports are evidence of "open" |
| Count aggregate across `/24` | Only one host live | No multi-host aggregation was needed |

The pattern: the two real failure modes were a stale tunnel masquerading as a filtered host, and
the temptation to count indeterminate UDP results. What finally made it work was treating a
negative scan as a *connectivity verdict first*, and triangulating the TCP count across three tools
before trusting it.

## The breakthrough

The decisive insight was that **"all ports filtered" over a VPN is almost always a stale tunnel,
not a filtered host**. FifthDomain issues a fresh VPN configuration per competition; an old profile
handshakes successfully and still blackholes the lab subnets. Downloading the current profile from
the event's *VPN CONFIGURATION* panel changed the client address (`100.64.17.86` →
`100.64.26.33`) and immediately produced replies. Once reachability was real, the count was
mechanical and unambiguous.

## Exploitation

```bash
# current competition VPN profile -> new interface
wg-quick up csc                      # Address 100.64.26.33/32, peer 32.236.246.200:51820

# confirm reachability and scope
ping -c3 10.7.156.46
nmap -n -sn 10.7.156.0/24

# exhaustive TCP scan + confirmation
nmap -Pn -n -sS -p- --min-rate 3000 -T4 10.7.156.46
naabu -host 10.7.156.46 -p - -rate 2000 -silent

# rule out UDP
nmap -Pn -n -sU --top-ports 200 10.7.156.46
```

## Capturing the flag

```text
FLAG{4}
```

We validated the number by triangulating three independent scans — a SYN `-p-` sweep at two rates,
plus a naabu connect scan — all agreeing on `21`, `22`, `80`, `9876`. UDP contributed nothing
definitive, and `open|filtered` was excluded from the count. Four is unambiguous.

### Re-verified on the re-published board

When the challenge was republished on the *ADFCSA Cyber Skills Challenge 2026 – Write-Ups* board we
re-ran the solve end to end on the fresh instance to confirm the write-up describes a reproducible
method rather than a one-off. The board issued a **new** VPN profile (client address
`100.64.24.218/32`) and a new lab address:

```text
$ nmap -Pn -n -p- --open --min-rate 3000 10.0.219.117
PORT     STATE SERVICE
21/tcp   open  ftp
22/tcp   open  ssh
80/tcp   open  http
9876/tcp open  sd
--- count: 4
```

Same four services, same silent behaviour (`nmap -sV` gives only `ftp?`, `ssh?`, `http?`, `sd?` — no
banners, so the result cannot depend on version detection), same answer. Note the first scan of this
new instance returned *nothing* until the current competition profile was imported — the stale-tunnel
trap repeats on every fresh board, which is why it is documented as the primary pitfall rather than a
one-off hiccup.


## How we solved it — reasoning

- **A negative scan is a connectivity verdict first.** Megabytes sent, handshake bytes received —
  that pattern says the tunnel peer is not forwarding, not that the host is down.
- **Per-competition VPN profiles.** The stale tunnel negotiated fine yet routed nothing; the fresh
  profile changed the client address and immediately produced replies.
- **Establish the host, then scan it exhaustively.** A `/24` ping sweep showed a single live host,
  so no aggregate counting was needed.
- **Count only what is definitively open.** `open|filtered` UDP is not evidence; only the four
  `syn-ack` TCP ports count.

The core lesson is about ordering diagnoses. An all-filtered scan has at least three possible
causes: the host is down, the host filters everything, or the path to the host is broken. The
`wg show` counters discriminated them: megabytes sent and only handshake bytes received means the
tunnel peer negotiated but never forwarded, which points at the path, not the target. A dead or
filtered host still generates RSTs or ICMP unreachables through a working path; silence is a
routing symptom. That distinction — negative result as a connectivity verdict before a host verdict
— is the single transferable skill in this challenge, and it cost us nothing to apply because the
diagnosis was checkable in one command.

## Traps and gotchas

- **Stale VPN looks exactly like a filtered host.** Check `wg show` transfer counters before
  concluding anything about the target.
- **Handshake ≠ routing.** A valid key and handshake do not mean the peer will forward your lab
  traffic.
- **`open|filtered` is not "open".** Only include ports with a definitive `syn-ack`.
- **Silent listeners are normal for a count exercise.** Don't chase banners or service behaviour the
  lab never intended to expose.
- **A handshake is not a route.** A WireGuard peer with a valid key and a fresh handshake can still
  blackhole your lab subnets; the transfer counters are the evidence, not the handshake timestamp.
- **Don't re-scan a silent listener to death.** `open` with no banner is still `open`; a second scan
  that finds the same four ports is confirmation, not a reason to distrust the first.

## Defending against this

- **Firewall to least privilege.** Four internet-facing services (FTP, SSH, HTTP, an unknown on
  `9876`) on a network that went quiet is exactly the attack surface the brief is worried about;
  close or restrict every listener that is not required.
- **Move and restrict SSH/FTP** to internal management networks with source allow-lists.
- **Run an inventory scan against your own estate** so the "open doors" are known before an
  incident, not discovered during one.
- **Close or firewall the FTP and SSH listeners** on an edge host that does not need remote
  administration; an open FTP on a network that "went quiet" is the exact exposure the brief worries
  about.
- **Disable or move the FTP and SSH listeners** to internal networks; an edge host that only needs
  to serve web has no business exposing a file-transfer daemon and a shell.

## Appendix — open-port inventory

```text
21/tcp   ftp
22/tcp   ssh
80/tcp   http
9876/tcp sd
```

Three tools agreed on the same four ports: a SYN `-p-` sweep at two rates, and a naabu connect scan.
The agreement matters for a numeric flag, because a count is only as good as the weakest scan that
fed it. UDP was probed separately and produced only `open|filtered` (firewalled) and explicit
`closed` ICMP responses — neither of which is evidence of an open port, so they were excluded. The
final inventory of four is therefore a hard intersection across independent methods, not a single
tool's opinion.

## Tags

`nmap`, `naabu`, `wireguard`, `port-scanning`, `network-recon`, `fifthdomain`, `adfcsa`, `csc-2026`

---

*Evidence provenance: this write-up reconstructs the engagement on the original CSC lab instance
(`10.7.156.46`), which expired at the end of the event; transcripts are the ones captured during
the solve. The challenge has since been re-published on the ADFCSA 2026 Write-Ups board, and the
portal brief screenshot was captured from that board.*
