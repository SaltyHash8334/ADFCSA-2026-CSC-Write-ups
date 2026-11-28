# Spin me right round like a rotor — the secret was the simulator's default plugboard

| | |
|---|---|
| **Competition** | ADF CSA Cyber Skills Challenge 2026 (CSC) |
| **Mission** | The First Broadcast |
| **Category** | Cryptanalysis (CA) |
| **Difficulty** | Advanced Beginner · 80 pts |
| **Target** | n/a — text-only cryptanalysis (no lab target) |
| **Flag** | `FLAG{hamilton}` |

![Challenge brief](../assets/spin-me-right-round-like-a-rotor.png)

## TL;DR

A text-only challenge hands over an eight-letter Enigma intercept, `ghbzd ney`, and a closing line from the brief
that the secret is "in how the machine is configured". The message decrypts on the **out-of-the-box
configuration of cryptii's online Enigma simulator** — an Enigma M3 with reflector B, rotors
VI‑I‑III, rings AAA, positions A/Q/L, and a ten-pair plugboard (`BQ CR DI EJ KW MT OS PX UZ GH`) —
to **HAMILTON**. The trap is that most solvers assume an empty plugboard; the default plugboard is
the missing piece. The recovered word is `hamilton`, so the flag is `FLAG{hamilton}`.

## The brief

> Not every clue the taskforce recovers comes straight off the broadcast. This one was scrawled
> across a downed system the night The Broadcaster first hijacked the 6pm news: "My friend says his
> mind is an enigma, and honestly, this message he left — ghbzd ney — proves it." Operation Cyber
> Muster wants the scribble read. Sometimes, the secret isn't in the message itself, but in how the
> machine is configured. Can you figure out the secret and unlock the flag?

**Flag format:** `FLAG{input}` (no spaces) · **Skills:** Enigma cryptanalysis, classical ciphers, simulator defaults

## What we were looking at

| Item | Detail |
|---|---|
| Target | None — no lab IP, handout, or attachment |
| Service | n/a — a static ciphertext `ghbzd ney` |
| Supplied artefacts | The brief text and the eight-letter intercept only |
| Credentials | n/a |

The challenge is pure cryptanalysis: an eight-letter ciphertext and a pop-culture wink ("my mind is
an enigma", the Patrick Star/SpongeBob *inner machinations of my mind* meme). The title and the
wording point unambiguously at a rotor machine, and the brief's explicit statement — "the secret isn't in the
message itself, but in how the machine is configured" — says the key is the *configuration*, not the
message content. With only eight letters there is no statistical attack; the key has to be found by
recognising where the configuration came from.

## Reconnaissance

1. Examine the ciphertext.

`ghbzd ney` → `GHBZDNEY` — eight letters, an Enigma-style 5-letter group plus a 3-letter remainder.

**Read:** the grouping itself is a fingerprint of Enigma output formatting.

2. Establish the search space.

An Enigma M3 over rotors I–VIII, reflectors A/B/C and all ring/position combinations with an empty
plugboard is roughly 1.2 × 10¹⁰ keys.

**Read:** exhaustive search over the standard space is feasible but was tried first and failed (see
below).

3. Test the standard online simulator defaults.

cryptii's Enigma page loads preconfigured with a complete demo key — M3, reflector UKW B, rotors
VI‑I‑III, rings A/A/A, positions A/Q/L, and a ten-pair plugboard.

**Read:** the intended configuration is the tool's own default, plugboard included.

## The investigation

### Hypothesis 1 — brute-force with an empty plugboard

The natural first pass was an exhaustive Enigma M3 search over rotors, reflectors and ring/position
settings, assuming no plugboard. That space does not contain the author's ciphertext under a
meaningful English message. It did, however, produce a thematic coincidence — `MINDISAN`
("MIND IS AN") — that looked convincing. A control run with 300 random eight-letter targets
produced zero hits, which made the coincidence look *more* convincing, not less: a thematic-looking
hit is not verification, but it took discipline to treat it as noise.

### Hypothesis 2 — the plugboard is part of the configuration

The brief said the secret is in the configuration, and the plugboard is the one configuration
component the brute-force had dropped. Adding cryptii's default plugboard and defaults turns
`GHBZDNEY` into `HAMILTON` exactly, and re-encrypting `HAMILTON` returns `GHBZDNEY` — a clean
round trip.

### Hypothesis 3 — the flag is case-sensitive

cryptii renders the default decode as lowercase `hamil ton`, and the flag placeholder is lowercase
(`FLAG{input}`). The primary submission is `FLAG{hamilton}`; if a case-sensitive checker rejects it,
`FLAG{HAMILTON}` is the only variant to try.

### Hypothesis 4 — eight letters make statistics useless

With only eight letters of ciphertext there is no frequency analysis, no repeated-letter crib and
no index of coincidence to lean on. The Enigma M3 keyspace is far too large for an eight-letter
message to act as its own crib, which is exactly why the brief steers away from the text: the key
has to come from the *configuration*, not from the message. This also explains why the
empty-plugboard brute force was the wrong frame. It treated the message as something to be
*decrypted by search*, when the challenge treats the message as something to be *decrypted by
recognising the machine's setup*. The five-letter-plus-remainder grouping was doing more work than
it first appeared: it told us the author was formatting output the way an Enigma simulator does,
which in turn pointed at the simulator itself as the source of the configuration.

## What didn't work

| Attempt | Result | What it ruled out |
|---|---|---|
| Exhaustive M3 search, empty plugboard | No meaningful plaintext | The author's key is outside the empty-plugboard space |
| Trust the `MINDISAN` coincidence | Platform rejected it | A thematic-looking hit is not verification |
| Assume the plugboard is irrelevant | Missed the key entirely | The plugboard *is* the "configuration" the brief names |
| Statistical attack on 8 letters | Impossible | The key must come from the configuration, not the text |

The pattern: the failures all stemmed from dropping the plugboard, which the brief had been quietly
pointing at the whole time. What finally changed our approach was testing the tool's *defaults*
rather than the cipher's full space — the easiest configuration to overlook is the one the
simulator preloads.

## The breakthrough

The decisive observation was that "configuration" includes the **plugboard**, and the easiest place
to find the intended configuration is the default key of the standard online simulator. cryptii's
Enigma page loads with a non-empty plugboard preinstalled, and feeding the ciphertext in with the
defaults untouched yields `hamil ton` immediately. An empty-plugboard exhaustive search had missed
it entirely and produced a convincing but wrong thematic hit — a reminder to test tool defaults,
plugboard included, and to verify by round-trip.

## Exploitation

Reference implementation with the plugboard (`verify_cryptii.py`):

```python
pairs = 'BQ CR DI EJ KW MT OS PX UZ GH'.split()
rotors = ['VI', 'I', 'III']       # left -> right
ref, rings, pos = 'B', (0,0,0), (0, 16, 11)   # A,A,A / A,Q,L

assert enigma_pb('GHBZDNEY', rotors, ref, rings, pos, pairs) == 'HAMILTON'
assert enigma_pb('HAMILTON', rotors, ref, rings, pos, pairs) == 'GHBZDNEY'
```

Round-trip check on the live tool:

```text
# cryptii.com/pipes/enigma-machine with defaults untouched
#   input  ghbzd ney  ->  output  hamil ton
#   input  hamilton   ->  output  ghbzd ney
```

Enigma is reciprocal, so typing either side into cryptii returns the other; the recovered message
is the flag (rendered lowercase by the tool).

## Capturing the flag

```text
FLAG{hamilton}
```

We validated it by round-trip: encrypting `HAMILTON` on the same defaults reproduces `GHBZDNEY`
exactly, which is the only reliable check for a short ciphertext where statistics cannot help. The
flag matches the brief's `FLAG{input}` placeholder form with no spaces.

## How we solved it — reasoning

- **Recognise the machine first.** "Enigma", "rotor", the 5+3 grouping and the pop-culture quote all
  point at an Enigma; the brief explicitly says the configuration is the work.
- **Test standard tool defaults before the full keyspace.** cryptii's Enigma page loads with a
  complete demo key including a non-empty plugboard; feeding the ciphertext with defaults untouched
  gives the answer in seconds.
- **Why brute force failed.** The empty-plugboard search space does not contain the author's key,
  and its one thematic hit (`MINDISAN`) was a coincidence — a lesson in not letting a
  plausible-looking output stand in for verification.
- **The plugboard is the "configuration".** Adding cryptii's default plugboard turns `GHBZDNEY`
  into `HAMILTON` exactly; re-encrypting confirms it.
- **General lesson:** for classical-cipher challenges, the intended key is often the tool's default
  state, and the round-trip is the verification that a single matching string is not.

Two deeper points are worth spelling out. First, the plugboard is not a minor tweak to the Enigma —
it is the single largest contributor to the machine's keyspace, and omitting it does not just
shrink the search space, it moves the true key entirely outside the space being searched. An
empty-plugboard search over the full rotor/ring/position grid can run to completion and still
contain nothing close to the author's configuration, which is precisely what happened here.
Second, the round-trip check is the only verification that matters for a message this short.
Because eight letters are below any statistical threshold, a single "decrypt" that produces an
English-looking word is not evidence; only encrypting that word back and recovering the original
ciphertext confirms the configuration. We ran that check in both directions and it held
exactly, which is what turned "HAMILTON" from a plausible guess into the answer.

## Traps and gotchas

- **Assuming an empty plugboard** is the core trap — the default simulator ships with ten plugboard
  pairs, and dropping them puts the true key outside your search space.
- **A thematic-looking hit is not verification.** `MINDISAN` ("MIND IS AN") looked deliberate; only
  a control run with random targets exposed it as noise.
- **Case sensitivity.** The tool renders lowercase; if the checker is case-sensitive, `FLAG{HAMILTON}`
  is the fallback.
- **Grouping is a fingerprint.** `GHBZD NEY` is not a random split — the 5+3 layout is how Enigma
  ciphertext was formatted, and noticing it narrows the field to rotor machines before any key is
  tried.
- **The plugboard's position matters.** Plugboard pairs swap letters *before* and *after* the rotor
  stack; a solver who models the rotors correctly but leaves the plugboard identity will never match
  the author's text, because the swap is applied at both ends of the reciprocal path.
- **Reciprocity can be exploited for verification.** Enigma encrypts and decrypts with the same
  machine and settings, so feeding the ciphertext and the candidate plaintext through the same
  configuration in opposite directions is a free, decisive check.

## Defending against this

- **Never ship a fixed or default key on a deployed Enigma (or any cipher).** The whole break rests
  on the key being the simulator's preloaded demo configuration.
- **Treat the plugboard as first-class key material** — it contributes substantially to keyspace and
  must be randomised, not omitted.
- **Avoid short messages with a static key**; a known-plaintext or chosen-configuration attack on an
  eight-letter text leaves no statistical defence.
- **Never reuse a published example key.** The break rests on the simulator's demo configuration
  being the production key; if the key had been generated fresh and kept secret, the eight-letter
  text would have been unbreakable by any practical means.
- **Treat the plugboard as key material in documentation and training.** Operators who think of the
  plugboard as an optional extra will, like our first pass, drop it and lose the very keyspace that
  protects the traffic.

## Appendix — configuration summary

```text
Machine : Enigma M3
Reflector: UKW B
Rotors  : VI I III
Rings   : A A A
Positions: A Q L
Plugboard: BQ CR DI EJ KW MT OS PX UZ GH
```

## Tags

`enigma`, `rotor`, `plugboard`, `simulator-defaults`, `classical-cipher`, `cryptanalysis`, `cryptii`

---

*Evidence provenance: this write-up reconstructs the engagement on the original CSC challenge,
which expired at the end of the event; transcripts are the ones captured during the solve. The
challenge has since been re-published on the ADFCSA 2026 Write-Ups board, and the portal brief
screenshot was captured from that board.*
