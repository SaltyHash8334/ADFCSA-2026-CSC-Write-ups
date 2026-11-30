# ADF CSA Cyber Skills Challenge 2026 — Write-Ups

**Competition:** ADF CSA Cyber Skills Challenge 2026 (CSC), run on the FifthDomain platform
**Team:** SaltyHash8334
**Challenges solved:** 40 — 32 individual challenges and 8 multi-flag mission chains across all 15 missions
**Flags recovered:** 78 `FLAG{...}` values across 40 entries (every tier flag of all eight mission chains)
**Status:** every flag in this repository was accepted by the platform during the event

---

## What this repository is

This is our entry for the CSC write-up competition. It is not a flag dump and not a set of
copy-pasted terminal transcripts. Each write-up is a reconstruction of an actual engagement: the
brief we were given, the reconnaissance we ran, the hypotheses we formed, **the approaches that
failed and why**, the observation that broke the challenge open, the exploit with annotated code,
and the reasoning that connects the two.

We wrote them this way because the interesting part of a CTF solve is never the final command. It is
the sequence of small evidential steps that turned an unknown service into a known one — and the
false starts that had to be disproved before the right idea could be believed.

### How each write-up is structured

| Section | What it answers |
|---|---|
| Front matter | Mission, category, difficulty, points, target, flag |
| TL;DR | The answer and the one-sentence flaw, for a reader in a hurry |
| The brief | The official brief, quoted, with the flag format |
| Attack chain at a glance | The whole chain as one ASCII diagram — host, trust boundary, credential, flag |
| What we were looking at | Target inventory, artefacts supplied, credentials |
| Reconnaissance | Numbered steps: command, output that mattered, what it established |
| The investigation | The chronological hypothesis chain — including the wrong ones |
| What didn't work | Attempt / result / what it ruled out |
| The breakthrough | The decisive observation |
| Exploitation | Step-by-step with annotated, runnable code |
| Capturing the flag | The exact output, and how we validated it was the right value |
| How we solved it — reasoning | The deduction chain and the generalisable lesson |
| Traps and gotchas | Pitfalls with symptom and fix |
| Defending against this | Specific controls for this class of system |

---

## The event in one page

The 2026 CSC ran as fifteen linked missions telling a single story: a masked broadcaster hijacks a
national news bulletin, an international taskforce (Operation Cyber Muster) is stood up, and the
estate behind the hijack is unwound one supplier at a time — a freight corridor, a maritime
telemetry vendor, a media analytics firm, a building-management platform, and finally the AI
decision engine that picks the targets.

Missions split into two shapes:

* **Individual challenges** (six missions, 69 tasks) — one service or artefact each, 50 to 340 points.
* **Multi-flag mission chains** (nine missions) — one lab estate, four to six flags, reached by
  pivoting through three to six hosts with a different trust boundary at every hop.

Our solves concentrated on the harder end: 25 of the 40 entries are Expert or Proficient tier, and
eight are multi-flag mission chains (two to six flags captured per chain).

---

## Index

<!-- INDEX-START -->
**Entries:** 40 · **Flags:** 78 · **Body words:** 69,648

Categories: NX (14), WX (7), BX (6), CA (5), DX (2), TA (1), HA (1), AX (1), AD (1), VA (1), OX (1)

| # | Challenge | Mission | Category | Difficulty | Flag |
|---|---|---|---|---|---|
| 1 | [GET /images/](writeups/getimages.md) | The First Broadcast | Traffic Analysis (TA) | Advanced Beginner · 80 pts | `FLAG{27/11/2023}` |
| 2 | [Open Ports](writeups/open-ports.md) | The First Broadcast | Network Exploitation (NX) | Novice · 50 pts | `FLAG{4}` |
| 3 | [Restart Service After](writeups/restart-service-after.md) | The First Broadcast | Host Analysis (HA) | Novice · 50 pts | `FLAG{1337}` |
| 4 | [Spin me right round like a rotor](writeups/spin-me-right-round-like-a-rotor.md) | The First Broadcast | Cryptanalysis (CA) | Advanced Beginner · 80 pts | `FLAG{hamilton}` |
| 5 | [TCP/IP Treasure Hunt](writeups/tcp-ip-treasure-hunt.md) | The First Broadcast | Network Exploitation (NX) | Novice · 50 pts | `FLAG{Apachehttpd2.4.62-OpenSSH7.6p1-OpenSSH8.9p1}` |
| 6 | [Notes to Self](writeups/notes-to-self.md) | Trust Exploited | Binary Exploitation (BX) | Proficient · 130 pts | `FLAG{a9f3c1e07d2b46f85c9a01e3d7b4f620}` |
| 7 | [phantomVault: Secrets on Command](writeups/phantomvault-secrets-on-command.md) | Trust Exploited | AI Exploitation (AX) | Proficient · 210 pts | `FLAG{b09ee0c192f78984f3dbc37601c4547e62e6fd86b6966f122581ce5f37fcbf18}` |
| 8 | [secondGear](writeups/secondgear.md) | Trust Exploited | Network Exploitation (NX) | Proficient · 210 pts | `FLAG{SMUGGLING_Sm0947fh48D}` |
| 9 | [Status Quo](writeups/status-quo.md) | Trust Exploited | Web Exploitation (WX) | Proficient · 210 pts | `FLAG{a3f8c2e1d4b7096a5e2f1c8d3b4e7f90}` |
| 10 | [ATLAS Tasking](writeups/atlas-tasking.md) | The Grid Under Siege | Binary Exploitation (BX) | Expert · 340 pts | `FLAG{c0ffee1234deadbeef5678cafef00dba}` |
| 11 | [Berth Right](writeups/berth-right.md) | The Grid Under Siege | Binary Exploitation (BX) | Proficient · 210 pts | `FLAG{b2d5163828f0ab58e8bdcc9a5b9e15bd}` |
| 12 | [BurntheWAF](writeups/burn-the-waf.md) | The Grid Under Siege | Database Exploitation (DX) | Proficient · 210 pts | `FLAG{S4n1t1z3_4ll_But_50uRc3_H45_W4y_In}` |
| 13 | [Countersign](writeups/countersign.md) | The Grid Under Siege | Cryptography (CA) | Proficient · 130 pts | `FLAG{8271062be747980d6a80b631b6ad1cca}` |
| 14 | [Dead Reckoning](writeups/dead-reckoning.md) | The Grid Under Siege | Binary Exploitation (BX) | Proficient · 130 pts | `FLAG{a3f1c9e07b42d85f6c1e9ab74d02f318}` |
| 15 | [H−C≡N (Part 1)](writeups/hcn-part-1.md) | The Grid Under Siege | Network Exploitation (NX) | Proficient · 210 pts | `FLAG{4r9hH.._wH0_P01S0n3D_7H3_w3LL!?}` |
| 16 | [Licence to Kill](writeups/licence-to-kill.md) | The Grid Under Siege | Binary Exploitation (BX) | Proficient · 210 pts | `FLAG{c79756b0935d068bd3dd1d83b5e88fdd40710960342f4da3aba4d9ed0170a44a}` |
| 17 | [Low Tide](writeups/lowtide.md) | The Grid Under Siege | Network Exploitation (NX) | Proficient · 210 pts | `FLAG{Tfw_R3d1s_R00t_Wr1t3_2_SSH}` |
| 18 | [Reinventing wheels for a ship](writeups/reinventing-wheels-for-a-ship.md) | The Grid Under Siege | API Development (AD) | Novice · 130 pts | `FLAG{re1nv3nt10n_helps_learn1ng}` |
| 19 | [NewsFlash](writeups/newsflash.md) | Turning the Tide | Vulnerability Assessment (VA) | Expert · 340 pts | `FLAG{6ed8245c60ec4abb4fd2bf0821d45165}` |
| 20 | [Osu](writeups/osu.md) | Turning the Tide | OS Exploitation (OX) | Proficient · 210 pts | `FLAG{0s_3xpl0itat1on_P@th_FTW}` |
| 21 | [Chain of Custody](writeups/chain-of-custody.md) | The Final Broadcast | Cryptography (CA) | Expert · 340 pts | `FLAG{cx7_crt_fault_lll_0a46584d08f800f3}` |
| 22 | [Cold Feet](writeups/cold-feet.md) | The Final Broadcast | Web Exploitation (WX) | Expert · 340 pts | `FLAG{a3f9c1e07d4b26885f0ac1de93427b61}` |
| 23 | [Composer's Block](writeups/composers-block.md) | The Final Broadcast | Web Exploitation (WX) | Expert · 340 pts | `FLAG{9f3c1a7e0d5b48627ea1c4f0b6d29e3a}` |
| 24 | [Field Day](writeups/field-day.md) | The Final Broadcast | Cryptanalysis (CA) | Expert · 340 pts | `FLAG{5175cbfcc3b1d5b264756cbe26c4b118fb6b15771769a17315f0126fe7a2adf1}` |
| 25 | [Gatecrasher](writeups/gatecrasher.md) | The Final Broadcast | Network Exploitation (NX) | Expert · 340 pts | `FLAG{f99b2a33a136c8901cc2367d2dec82eaee690abb762586cb93672e0aed91d854}` |
| 26 | [Legacy Service](writeups/legacy-service.md) | The Final Broadcast | Database Exploitation (DX) | Expert · 340 pts | `FLAG{M41nfr4m3_Br34ch_1n_Pr0gr3ss}` |
| 27 | [Lights Out](writeups/lights-out.md) | The Final Broadcast | Web Exploitation (WX) | Expert · 340 pts | `FLAG{helix_bms_csw22_prototype_pollution_rce_9f4c2a}` |
| 28 | [Rubber Stamp](writeups/rubber-stamp.md) | The Final Broadcast | Cryptanalysis (CA) | Expert · 340 pts | `FLAG{e87af542e022f366ddc4285f9326331e869a04d6}` |
| 29 | [Save State](writeups/save-state.md) | The Final Broadcast | Web Exploitation (WX) | Expert · 340 pts | `FLAG{74db14d69a32f790c2f3c93e9b2b30a7}` |
| 30 | [Unfathomable](writeups/unfathomable.md) | The Final Broadcast | Binary Exploitation (BX) | Expert · 340 pts | `FLAG{Vho5y6k77qCeMpPxrVkAotEyzgEGXTiE}` |
| 31 | [Shadow Network](writeups/shadow-network.md) | Shadow Network | Network Exploitation (NX) — multi-tier pivot chain | Multi-tier mission · 5 of 5 flags (890 pts) | 5 flags — `FLAG{VELORIS-PORTAL-7A1C9E4B22D08F63}` … `FLAG{VELORIS-CAMPAIGN-36EF6B06A828DE7F}` |
| 32 | [True North](writeups/true-north.md) | True North | Network Exploitation (NX) — multi-tier pivot chain | Multi-tier mission · 1020 pts | 5 flags — `FLAG{75d41a0dd19ab116acdbcf81f259d3f7504dddfb582e38625d15b9f4ae965566}` … `FLAG{n0rs3ll_datadb_r00t_5c9a2f6b}` |
| 33 | [Beneath the Surface](writeups/beneath-the-surface.md) | Beneath the Surface | Network Exploitation (NX) — multi-tier pivot chain | Multi-tier mission · 6 of 6 flags (1,310 pts) | 6 flags — `FLAG{db1833f6136003fabae684e1fa6bca41}` … `FLAG{e92226d0ba1dcafa8aeb76099887365f8032a3f517cd987aaf34c0c8015e3602}` |
| 34 | [Machine Breaker](writeups/machine-breaker.md) | Machine Breaker | Network Exploitation (NX) — multi-tier pivot chain | Multi-tier mission · 1100 pts | 5 flags — `FLAG{7a3f8c1e2b9d4f6a8e5c2d1f3b7a9e4c}` … `FLAG{f0rg3d_th3_dec1s10n_3ngin3}` |
| 35 | [Hunting the Signal](writeups/hunting-the-signal.md) | Hunting the Signal | Network Exploitation (NX) — multi-tier pivot chain | Multi-tier mission · 890 pts | 4 flags — `FLAG{TG-CAMP-4B8E1F0A-7C2D-EXPORT-SIGN}` … `FLAG{9924f4c09b67c625b747aab35aaae884}` |
| 36 | [Breakpoint](writeups/breakpoint.md) | Breakpoint | Network Exploitation (NX) — multi-tier pivot chain | Multi-tier mission · 1100 pts | 6 flags — `FLAG{891de74b9da642098dcdc5a02cb7ace1}` … `FLAG{br0adcast_adm1ssion_k3y!}` |
| 37 | [Human Advantage](writeups/human-advantage.md) | Human Advantage | Network Exploitation (NX) — multi-tier pivot chain | Multi-tier mission · 1230 pts | 5 flags — `FLAG{ak9PL3Srk8t08pHIfbENreSFn0QOuhnP}` … `FLAG{CADUCEUS-HERALDS-SILVER-TONGUE}` |
| 38 | [The Silence After](writeups/the-silence-after.md) | The Silence After | Network Exploitation (NX) — multi-tier pivot chain | Multi-tier mission · 1440 pts | 6 flags — `FLAG{6c53d8b893a2cc1cb6d6049baeb2f65804c7f24311f84d79aa0cddb5981b85b6}` … `FLAG{4cf6cd2841832ba36a44fabe8d31172a}` |
| 39 | [OpenPorts (Kelvin Harbour)](writeups/openports-kelvin-harbour.md) | Off-board task (original CSC delivery) | Web Exploitation (WX) | Proficient · 5 flags (off-board task) | 5 flags — `FLAG{KH_XXE_a3d92c7b1e4f60852c8907a5d3b1e920}` … `FLAG{KH_STRONGROOM_9b1c7d5f3e2a4068ac05b9e3d1f7a2c48b64d0e5f9a3c6b2d8e0f4a1c7b3d9e5}` |
| 40 | [OpenPorts](writeups/openports-whiskerbrook.md) | Off-board task (original CSC delivery) | Web Exploitation (WX) | Novice · 1 flag (off-board task) | `FLAG{WB-VAULT-KEY-7734-HOUSEBLEND}` |
<!-- INDEX-END -->

---

## Print editions

Every write-up is also rendered as a styled PDF — the same content, laid out like the write-ups we
learn from: stat cards, tinted section headers, window-framed code blocks and a kill-shot flag panel.

* **[The whole submission](pdf/ADFCSA-2026-CSC-Write-Ups.pdf)** — 369 pages, in mission order.
* **One PDF per challenge** — `pdf/<slug>.pdf`, linked at the top of each write-up.
* Build kit and method: [`pdf/README.md`](pdf/README.md) (Markdown → HTML → Chromium print, CSS in
  `pdf/style.css`; the Markdown stays the source of truth).

---

## Method

### Working the board

The board paginates its task list, gives every lab its own access IP, and serves handouts as
short-lived download links. Practical lessons that shaped every entry here:

* **Pull the competition's own VPN profile before diagnosing a target.** A profile from an earlier
  event handshakes perfectly and forwards nothing: `wg show` shows megabytes sent and a few hundred
  bytes received, and every port scans `filtered`. That signature is a connectivity verdict, not a
  dead lab. It recurred on the re-published board as well.
* **Re-read the panel's `VPN Access IP` after any reset.** Each new instance lands in a different
  /24, and the previous instance's hosts stay reachable long enough to mislead a rescan.
* **The lab clock outranks completeness.** Extend first, analyse second.

### Solving

Our default order of work on an unknown target:

1. **Fingerprint before attacking.** Banner, protocol framing, error vocabulary. An error string is
   a free oracle about internal state.
2. **Enumerate exhaustively where the space is small.** A three-byte dispatch is 26³ probes; a
   6-character key space is worth a script. Proof beats guessing.
3. **Measure, don't intuit.** Byte boundaries, timing, response length, HTTP status distinctions.
   Several of these write-ups turn on a single measured number (32 vs 33 bytes, 4 vs 6 requests per
   second, a `200` vs `400` on the same payload).
4. **When a read is refused in every state, ask which field the refusal reads.** That question solved
   *Berth Right*, *Notes to Self* and *Unfathomable*.
5. **Keep a negative-results log.** Half of the "What didn't work" tables in this repository exist
   because the negative result was the evidence that changed the model.

### Tooling

Kali Linux (arm64) with `nmap`, `netcat`, `curl`, `sqlmap`, `hashcat`/`john`, `gdb` + `pwndbg`,
`pwntools`, `Ghidra` (headless) and `radare2`; Python 3 with `pycryptodomex`, `fpylll`, `z3` and
SageMath for the lattice and partial-key work; Burp Suite and the browser for the web challenges;
`tshark`/`tcpdump` and `volatility3` for the forensic ones. Custom scripts are included in the
appendices rather than described.

---

## Notes on evidence and honesty

* Every command, banner, address and error string shown is from the engagement notes. Where a value
  is no longer recoverable we say so instead of reconstructing it plausibly.
* Lab instances expire. The IPs in these write-ups belong to the original event instances and no
  longer answer; the challenges were later re-published on a *Write-Ups* board.
* Every mission chain in this set is complete: all eight were taken to their final flag, and the
  crown values were confirmed by the estate verifiers where one was supplied.
* Flags are reproduced exactly as accepted by the platform, including case and punctuation.

## Repository layout

```
README.md                    this index
writeups/<slug>.md           one write-up per challenge
assets/                      the few artefacts worth shipping (console capture,
                             scan transcripts)
```
