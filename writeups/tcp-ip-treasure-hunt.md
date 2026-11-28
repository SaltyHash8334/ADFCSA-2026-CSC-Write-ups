# TCP/IP Treasure Hunt — the third service lives on a second host

| | |
|---|---|
| **Competition** | ADF CSA Cyber Skills Challenge 2026 (CSC) |
| **Mission** | The First Broadcast |
| **Category** | Network Exploitation (NX) |
| **Difficulty** | Novice · 50 pts |
| **Target** | `10.4.110.153` (+ `10.4.123.107`) — two hosts in the `10.4.0.0/16` lab |
| **Flag** | `FLAG{Apachehttpd2.4.62-OpenSSH7.6p1-OpenSSH8.9p1}` |

![Challenge brief](../assets/tcp-ip-treasure-hunt.png)

## TL;DR

The challenge asks for three service/version components, but the supplied access IP
(`10.4.110.153`) exposes only two services (`OpenSSH` and `Apache httpd`). That mismatch was the
evidence that another host must exist. A TCP-RST live-host sweep across the `10.4.0.0/16` range
found a second responsive host (`10.4.123.107`), whose `2222/tcp` ran a *different* OpenSSH
(`8.9p1`). Nmap version detection over all three listeners, concatenated per the flag rules,
produced `FLAG{Apachehttpd2.4.62-OpenSSH7.6p1-OpenSSH8.9p1}`.

## The brief

> Somewhere in the wreckage of last night's hijack sits a cluster of hosts the taskforce cannot yet
> account for: some answering, others dark. Map out the network, identify the running services on
> each host, and extract their version details. The service versions you find, pieced together in
> the specified format, make up the flag. Use the exact service/product name as identified by Nmap,
> concatenate product with version without spaces, exclude OS/distribution information, list
> services alphabetically, and join with a single hyphen.

**Flag format:** `FLAG{Service1Version-Service2Version-Service3Version}` · **Skills:** Nmap, live-host discovery, service/version fingerprinting

## What we were looking at

| Item | Detail |
|---|---|
| Target | `10.4.110.153` (access IP) and the surrounding `10.4.0.0/16` lab |
| Service | Three TCP listeners across two hosts: OpenSSH ×2, Apache httpd ×1 |
| Supplied artefacts | The access IP only |
| Credentials | n/a |

The wording says "a cluster of hosts" with some up and others silent, so a scan of only the access
IP would be incomplete. The flag format expects three service/version components, but the access IP
exposes only two services — that mismatch is the clue that a second host exists. The whole task is
reconnaissance and fingerprinting discipline: map the instance, not just the one IP you were handed.

The discovery discipline matters as much as the tooling. ICMP echo is not a reliable liveness
signal in this lab, so liveness was established with a TCP SYN probe to a normally closed port —
any host that answers with a TCP RST is alive — and the full-port scan was then confined to the two
hosts that actually responded. Version detection (`--version-all`) resolved the banners, and the
flag rules did the rest: Nmap's product name concatenated with the bare version, distro suffixes
dropped, and components joined alphabetically by service name.

## Reconnaissance

1. Anchor the route to the lab.

```bash
$ ip route get 10.4.110.153
# 10.4.110.153 dev csc src 100.64.26.33
```

**Read:** the VPN route uses the `csc` interface; the source address is the current event profile.

2. Sweep the access IP's `/16` for live hosts with a TCP SYN probe.

ICMP discovery is unreliable in this lab, so a TCP SYN probe to a normally closed port was used —
any host returning a TCP RST is alive:

```bash
$ sudo python3 /home/davey/.hermes/skills/ctf/fifthdomain-ctf/scripts/discover_hosts.py \
    10.4.0.0/16 100.64.26.33
```

```text
10.4.110.153 RA
10.4.123.107 RA
```

**Read:** two live hosts, not one.

3. Full-port scan only the live hosts.

```bash
$ sudo nmap -sS -Pn -n -p- --min-rate 4000 -T4 --max-retries 2 \
    10.4.110.153 10.4.123.107
```

```text
10.4.110.153
  2222/tcp open
  8080/tcp open

10.4.123.107
  2222/tcp open
```

**Read:** three open TCP ports total — two on the access IP, one on the second host.

## The investigation

### Hypothesis 1 — the flag needs three services from the access IP alone

The access IP exposes only `2222` and `8080`, yet the flag format demands three components. Either
there is a third hidden listener on the access IP (ruled out by the full-port scan), or a second
host holds it. The full scan settled it: two ports on `10.4.110.153`, one on `10.4.123.107`.

### Hypothesis 2 — the two OpenSSH instances are the same version

Nmap version detection showed they are not: the access IP runs `OpenSSH 7.6p1`, the second host
runs `OpenSSH 8.9p1`. The challenge rules say to keep both OpenSSH entries because they are
separate service instances at different versions.

### Hypothesis 3 — include the distro suffix in the version

The rules explicitly exclude OS/distribution information, so Nmap's `7.6p1 Ubuntu 4` and
`8.9p1 Ubuntu 3ubuntu0.17` suffixes must be stripped to `7.6p1` and `8.9p1`.

### Hypothesis 4 — the two OpenSSH banners must be kept distinct

Nmap's version grammar appends distro packaging (`7.6p1 Ubuntu 4`), but the flag format's rules are
strict: product name concatenated with the bare version. The temptation is to clean the strings too
far — collapsing both OpenSSH entries into one because they share a product name. The rules resolve
it: they are separate service instances at different versions, so both `OpenSSH7.6p1` and
`OpenSSH8.9p1` are components, and the alphabetical ordering applies to the *service name* first
(Apache before OpenSSH), then to the version within a name.

### Hypothesis 5 — the sweep must be bounded to the access IP's /16

The lab is a large range, but scanning all of it would be slow and noisy. Anchoring the live-host
sweep on the access IP's own `/16` — the subnet the supplied host belongs to — kept the probe fast
and the result unambiguous: exactly two hosts answered, and their combined open ports (three)
matched the flag's component count exactly. The bound is not arbitrary; it comes from the access
IP's network prefix, which is the one piece of topology the brief hands you for free.

## What didn't work

| Attempt | Result | What it ruled out |
|---|---|---|
| Scan only the access IP | Only 2 services found | A third host/service must exist |
| ICMP ping sweep of the `/16` | Unreliable in this lab | ICMP discovery misses hosts that drop echo |
| Include Nmap's `Ubuntu 4` / `Ubuntu 3ubuntu0.17` suffix | Violates the rules | OS/distribution info is excluded by the format |
| Collapse the two OpenSSH entries into one | Wrong component count | Separate instances at different versions are both kept |

The pattern: every failure was a scoping or formatting mistake — assuming one host, using ICMP
discovery, or carrying distro suffixes into the flag. What finally made it work was treating the
flag format's *component count* as a live hypothesis that forced us to look for a second host.

## The breakthrough

The decisive observation was that the third service is not hidden on the access IP — it is a
second OpenSSH instance on another live host in the same `/16` lab instance. The flag format
expects three components and the access IP only had two, which is the evidence that forced the
wider sweep. Anchoring the sweep on the access IP's `/16` (rather than the entire lab range) kept
it bounded, and TCP-RST discovery found `10.4.123.107` where ICMP would have missed it.

## Exploitation

Version detection against the three discovered listeners:

```bash
$ nmap -Pn -n -sV --version-all -p 2222,8080 \
    -oA /tmp/treasure_versions \
    10.4.110.153 10.4.123.107
```

```text
10.4.110.153:2222  OpenSSH 7.6p1 Ubuntu 4 (Ubuntu Linux; protocol 2.0)
10.4.110.153:8080  Apache httpd 2.4.62 ((Unix))
10.4.123.107:2222  OpenSSH 8.9p1 Ubuntu 3ubuntu0.17 (Ubuntu Linux; protocol 2.0)
```

Applying the rules — Nmap product name, concatenated with version (no spaces), OS/distro suffix
excluded, both OpenSSH entries kept, sorted alphabetically by service name:

```text
Apachehttpd2.4.62
OpenSSH7.6p1
OpenSSH8.9p1
```

## Capturing the flag

```text
FLAG{Apachehttpd2.4.62-OpenSSH7.6p1-OpenSSH8.9p1}
```

We validated the components against the rules one by one: the product names are Nmap's exact
strings (`Apache httpd`, `OpenSSH`), each concatenated with its version with no spaces, the distro
suffixes removed, both OpenSSH instances kept, and the three joined alphabetically by service name
with single hyphens.

## How we solved it — reasoning

- **The component count was the map.** Three components required, two services on the access IP —
  that arithmetic is the evidence of a second host.
- **Discovery method matters.** A ping sweep misses hosts that drop ICMP; a TCP SYN probe to a
  normally closed port (RST = alive) is the reliable substitute in this lab.
- **Version strings need the rules applied mechanically.** Nmap reports distro packages
  (`7.6p1 Ubuntu 4`); the challenge's exclusion clause means the correct values are `7.6p1` and
  `8.9p1`.
- **Distinct instances stay distinct.** Two OpenSSH listeners at different versions are two
  components, not a duplicate to deduplicate.

The single most useful signal in the whole challenge was the arithmetic of the flag format. The
brief demands three components joined by hyphens, and the access IP offered only two services. A
solver who stops there has to either invent a third service or accept that a second host exists; the
latter is the only hypothesis the evidence supports. That is the difference between scanning the
target you were handed and mapping the *instance* — and it is a difference that shows up constantly
in the field, where a single public IP is rarely the whole estate. The live-host sweep was bounded
by anchoring on the access IP's own `/16` rather than the entire lab range, which kept the probe
fast and the result unambiguous.

## Traps and gotchas

- **Assuming one host.** The flag's three-component format contradicts a single-IP scan; reconcile
  the contradiction before trusting the scan.
- **ICMP unreliability.** In this lab ICMP discovery is not dependable; use TCP RST probes.
- **Carrying distro suffixes** into the flag is the easiest formatting slip — `7.6p1`, not
  `7.6p1 Ubuntu 4`.
- **Alphabetical ordering** by *service* name means `Apache` sorts before `OpenSSH`, and both
  OpenSSH entries sort by version among themselves.
- **Nmap reports a distro package, not a version.** `OpenSSH 7.6p1 Ubuntu 4` is three tokens; the
  flag wants only `7.6p1`. Strip the suffix mechanically, don't eyeball it.
- **Sort by service name, then version.** `Apachehttpd...` precedes both `OpenSSH...` entries, and
  `OpenSSH7.6p1` precedes `OpenSSH8.9p1`; a hyphen in the wrong place fails a strict checker.

## Defending against this

- **Minimise exposed services.** Each open listener here (two SSH daemons, one HTTP server) is
  attack surface; consolidate or firewall anything not strictly needed.
- **Move SSH off default ports and restrict by source** — the two OpenSSH instances are the kind of
  fingerprint that immediately identifies a host's purpose.
- **Keep service versions current and strip version banners** where possible, so an attacker cannot
  enumerate exact patch levels.
- **Segment the lab network** so a single access IP does not reveal the whole `/16` to a sweep.
- **Reduce banner detail.** Version strings that leak exact patch levels (`8.9p1`) make a host's
  attack surface enumerable; genericise service banners where the protocol allows.
- **Consolidate duplicate services.** Two independent SSH daemons at different patch levels is
  exactly the kind of drift a defender should eliminate before it becomes a fingerprint.
- **Document the estate map.** Knowing which hosts and services live in a lab `/16` turns "find the
  second host" from a sweep into a lookup.

## Appendix — key commands

```bash
ip route get 10.4.110.153
sudo python3 .../discover_hosts.py 10.4.0.0/16 100.64.26.33
sudo nmap -sS -Pn -n -p- --min-rate 4000 -T4 --max-retries 2 10.4.110.153 10.4.123.107
nmap -Pn -n -sV --version-all -p 2222,8080 10.4.110.153 10.4.123.107
```

The discovery script used a TCP SYN probe to a normally closed port rather than ICMP, because hosts
in this lab drop echo requests. Any host that answers with a TCP RST is alive, which is a more
reliable liveness signal on networks that filter ICMP. The full-port scan then ran only against the
two responsive hosts, and version detection (`--version-all`) resolved the banners. The whole flow —
route check, liveness sweep, full-port scan, version detection — is the standard recon ladder, and
the flag rules simply encode what each rung of the ladder is supposed to produce.

## Tags

`nmap`, `network-recon`, `service-enumeration`, `tcp`, `fifthdomain`, `adfcsa`

---

*Evidence provenance: this write-up reconstructs the engagement on the original CSC lab instance
(`10.4.110.153` / `10.4.123.107`), which expired at the end of the event; transcripts are the ones
captured during the solve. The challenge has since been re-published on the ADFCSA 2026 Write-Ups
board, and the portal brief screenshot was captured from that board.*
