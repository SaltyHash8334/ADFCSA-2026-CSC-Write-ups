# Restart Service After — reading wuauserv's failure-action delay, not its reset period

| | |
|---|---|
| **Competition** | ADF CSA Cyber Skills Challenge 2026 (CSC) |
| **Mission** | The First Broadcast |
| **Category** | Host Analysis (HA) |
| **Difficulty** | Novice · 50 pts |
| **Target** | `windows vm` — Windows 10 Pro 22H2 (build 19045.3469), VDI via `prod.vdi.fifthdomain.pro` |
| **Flag** | `FLAG{1337}` |

![Challenge brief](../assets/restart-service-after.png)

## TL;DR

ANCHOR handed over a recovered Windows host from the 6pm hijack and asked one question about its
service configuration: *what is the Restart Service After (minutes) value for Windows Update
(`wuauserv`)?* The answer is the restart **delay** embedded in the service's failure actions, not
the reset period. On this host the delay is `80220000` milliseconds — **1337 minutes** — a
deliberate leet-speak value that also self-confirms the arithmetic (`1337 × 60000 = 80220000`). The
flag is `FLAG{1337}`.

## The brief

> A recovered Windows host from the 6pm hijack sits in front of you. The taskforce needs one
> specific detail from its own service configuration, and the clock is running. Work the host like
> the analyst you are: read the Windows Update service's recovery settings and report the Restart
> Service After (minutes) value. The host is accessed through the lab's Windows VM VDI.

**Flag format:** `FLAG{numeric-value}` · **Skills:** Windows service recovery, `sc qfailure`, registry forensics, VDI operation

## What we were looking at

| Item | Detail |
|---|---|
| Target | `windows vm` — Windows 10 Pro 22H2 (build 19045.3469) |
| Service | `wuauserv` (Windows Update) — recovery/failure-action configuration |
| Supplied artefacts | Guacamole VDI session (`https://prod.vdi.fifthdomain.pro/?token=…`) |
| Credentials | `Gothmog` / `Balrog` |

The challenge is a host-analysis exercise on a single Windows box with no VPN-reachable IP — the
only interface is a Guacamole VDI canvas. The question is worded in the language of the Services
console *Recovery* tab, where "Restart Service After (minutes)" is the delay applied when a
failure action of type *Restart the Service* fires. The trap is that the console surfaces a second,
similar-sounding number — the reset period — and reading the wrong field produces a nonsensical
answer.

The two time fields are easy to confuse precisely because they sit on the same screen and both are
"about time". `RESET_PERIOD` is the window in which the failure counter resets; the restart delay
is the per-action `Delay`. The question's wording — "Restart Service After (minutes)" — is the
Services console's label for the latter, so the field to convert is `FAILURE_ACTIONS … Delay`, and
the conversion is a plain division by 60000. The planted value confirms the reading: a stock host
defaults to 60000 ms, and a hand-planted 80220000 ms is 1337 minutes on the nose.

## Reconnaissance

1. Connect to the VDI and log in.

The lab exposes only a Guacamole VDI session; no VPN IP is published, so RDP/SMB/WinRM were out.
We connected with the one-time token from the portal's `CONNECT TO "WINDOWS VM" VM VDI` button and
logged in at the lock screen as `Gothmog` / `Balrog`.

2. Open `cmd` and query the service recovery configuration.

```text
C:\Users\Gothmog>sc qfailure wuauserv
[SC] QueryServiceConfig2 SUCCESS

SERVICE_NAME: wuauserv
        RESET_PERIOD (in seconds)  : 86400
        REBOOT_MESSAGE             :
        COMMAND_LINE               :
        FAILURE_ACTIONS            : RESTART -- Delay = 80220000 milliseconds.
```

**Read:** two numbers are on screen; only one can be expressed as "restart after N minutes".

![wuauserv failure actions](../assets/restart-service-after-wuauserv.png)

## The investigation

### Hypothesis 1 — the answer is the stock default

A real Windows host default for the restart delay is `60000` ms (1 minute). An earlier hypothesis
of `FLAG{0001}` (the stock value) was rejected by the platform, which proved the host had been
modified and forced a read of the live configuration rather than a default guess.

### Hypothesis 2 — the answer is the reset period (rejected)

`RESET_PERIOD` is `86400` seconds (24 h) — the time before the failure counter resets, a *different*
field. Converting it as a delay would produce a nonsensical "1440 minutes" answer. The question's
"Restart Service After" wording is GUI language for the *Recovery* tab's restart delay, which maps
to the `FAILURE_ACTIONS … Delay` field, not `RESET_PERIOD`.

### Hypothesis 3 — the delay is the planted value

The delay is `80220000` milliseconds. Dividing by 60000 gives exactly `1337.0` minutes — a
deliberate leet-speak value — and `1337 × 60000 = 80220000` reproduces the register exactly. That
self-consistency, plus the fact that a real default is 1 minute, corroborates that this is the
intended field and not a misread.

### Hypothesis 4 — the registry corroborates the live query

`sc qfailure` reads the service's `FailureActions` value from the registry, so the two are the same
data in different dresses. Reading the binary blob directly confirmed the layout: bytes 0–3 hold
the reset period (seconds, `0x00015180` = 86400), bytes 12–15 the action count, and each
subsequent 8-byte action is `{ type (4), delay_ms (4) }`, so the first RESTART action's delay sits
at offset 20. Cross-checking the GUI-equivalent query against the raw registry bytes removed any
doubt that the `80220000` was transcribed correctly from a low-resolution VDI screen.

## What didn't work

| Attempt | Result | What it ruled out |
|---|---|---|
| Guess `FLAG{0001}` (stock default) | Platform rejected it | The host was modified; the value must be read live |
| Convert `RESET_PERIOD` (86400 s) as the answer | Nonsensical "1440 minutes" | `RESET_PERIOD` is the reset counter, not the restart delay |
| Reach the host over RDP/SMB/WinRM | No VPN IP published | Only the VDI canvas is the interface |
| Send `Enter` keystrokes through the VDI canvas | Never reached the guest | Guacamole keyboard input is lossy; `Ctrl+M` works |

The pattern: the failures were a mix of guessing instead of reading, misreading a similar-looking
field, and tooling friction in the VDI layer. What finally made it work was reading the question
literally, querying `sc qfailure`, and doing the arithmetic in both directions to confirm which of
the two fields the wording named.

## The breakthrough

The decisive insight was reading the question literally. "Restart Service After" is the Services
console *Recovery* tab's wording, and `sc qfailure` surfaces exactly two numbers — `RESET_PERIOD`
and `FAILURE_ACTIONS … Delay`. Only the `Delay` field can be expressed as "restart *after* N
minutes"; `RESET_PERIOD` is "reset fail count after", a separate spinbox. Once the field was
identified, the arithmetic self-confirmed: `80220000 ms → 1337.0 min`, and `1337 × 60000`
reproduces the raw value exactly.

## Exploitation

```text
C:\Users\Gothmog>sc qfailure wuauserv
[SC] QueryServiceConfig2 SUCCESS

SERVICE_NAME: wuauserv
        RESET_PERIOD (in seconds)  : 86400
        REBOOT_MESSAGE             :
        COMMAND_LINE               :
        FAILURE_ACTIONS            : RESTART -- Delay = 80220000 milliseconds.
```

The registry equivalent (`FailureActions` binary value) stores the same data:

- bytes 0–3 = reset period (seconds) → `0x00015180` = 86400
- bytes 12–15 = action count
- each 8-byte action = `{ type (4), delay_ms (4) }` → first RESTART action delay at offset 20

Conversion:

```text
80220000 ms / 60000 = 1337 minutes
```

## Capturing the flag

```text
FLAG{1337}
```

We validated it by exact two-way arithmetic (`80220000 ms → 1337.0 min`, and `1337 × 60000 =
80220000`), which proves the value was read correctly and that the field is the one the question
names. The flag matches the brief's `FLAG{numeric-value}` format.

## How we solved it — reasoning

- **Read the question literally.** "Restart Service After" is GUI wording from the *Recovery* tab;
  only `Delay` can be expressed as "restart after N minutes".
- **Sanity-check both ways.** The exact conversion in both directions rules out a misread decimal or
  a wrong field.
- **The planted value self-identifies.** A real default is 1 minute; 1337 minutes is hand-planted,
  corroborating the intended field.
- **Evidence correlation over guesswork.** The rejected `FLAG{0001}` guess proved the host was
  modified and forced a live read.

The question is a trap for anyone who knows Windows well enough to recognise the *Recovery* tab but
not well enough to distinguish its two time fields. `RESET_PERIOD` is how long the failure counter
takes to clear; the restart delay is the per-action `Delay`. Both are "about time" and both appear
on the same screen, but only one can be restated as "restart after N minutes". The planted value
settles it: a real host defaults the restart delay to 60000 ms, so a value of 80220000 ms — exactly
1337 minutes — is hand-planted, and the fact that `1337 × 60000` reproduces the raw register to the
millisecond is a round-trip check that no transcription error survived.

## Traps and gotchas

- **`RESET_PERIOD` is a different field.** It is the failure-counter reset window (86400 s), not the
  restart delay; converting it gives the wrong answer.
- **Guacamole VDI keyboard input is lossy.** Plain `Enter` never reached the guest, and long strings
  arrived truncated. Use **`Ctrl+M`** (carriage return) instead of `Enter`, type with ≥0.4 s gaps,
  wait ~4 s before executing, and enlarge the viewport (`Emulation.setDeviceMetricsOverride`) so the
  console text is legible enough to transcribe digits exactly.
- **Mouse clicks do work through the canvas** — use them for the logon form rather than fighting the
  keyboard.
- **`RESET_PERIOD` is in seconds, the delay in milliseconds.** Mixing the units is the fastest way to
  a wrong answer (`86400 s ÷ 60000` is nonsense).
- **The stock default is 60000 ms, not 1337.** A solver who guesses stock values instead of reading
  the live host will answer `FLAG{0001}` and fail — the host had been deliberately modified.
- **VDI clipboard and paste can drop characters too.** If you paste a value rather than typing it,
  verify the on-screen echo before executing — a dropped digit in `80220000` would silently corrupt
  the answer.

## Defending against this

- **Restore sensible service-recovery defaults** (`60000` ms restart delay) so a planted value
  cannot masquerade as a legitimate configuration.
- **Treat service recovery settings as configuration to be audited** — compare `FailureActions`
  registry values against a hardened baseline and alert on drift.
- **Document the recovery posture** of critical services like `wuauserv` so an analyst can
  distinguish a legitimate tuning from an adversary's modification.
- **Harden VDI keyboard/paste behaviour** so operational consoles are not a reliability bottleneck
  during an incident.
- **Apply and audit a hardened service-recovery baseline** so a planted `1337`-minute delay stands
  out immediately against the stock 60000 ms default.
- **Monitor `FailureActions` drift** for critical services like `wuauserv`; an adversary who can
  write that value controls when (and whether) patching recovers.
- **Baseline the recovery configuration of critical services** in the estate's CMDB, so an analyst
  can distinguish a legitimate tuning from an adversary's modification without guessing at
  defaults.

## Appendix — registry mapping

```text
FailureActions (REG_BINARY):
  [0:4]  reset period (seconds)   -> 0x00015180 = 86400
  [12:16] action count
  [20:24] first RESTART action delay (ms) -> 80220000
```

The VDI layer was the real adversary in this challenge. Guacamole's keyboard path dropped plain
`Enter` and truncated long strings, so two workarounds were needed: send `Ctrl+M` (carriage return)
instead of `Enter`, and type with ~0.4 s gaps followed by a short settle delay. Enlarging the
browser viewport via `Emulation.setDeviceMetricsOverride` made the console text legible enough to
transcribe the digits exactly — a reminder that in host-analysis challenges, the remote-control
transport can be a bigger obstacle than the host itself.

## Tags

`windows`, `service-recovery`, `sc-qfailure`, `wuauserv`, `host-analysis`, `digital-forensics`, `guacamole`, `vdi`

---

*Evidence provenance: this write-up reconstructs the engagement on the original CSC lab instance
(`windows vm`, VDI via `prod.vdi.fifthdomain.pro`), which expired at the end of the event;
transcripts are the ones captured during the solve. The challenge has since been re-published on
the ADFCSA 2026 Write-Ups board, and the portal brief screenshot was captured from that board.*
