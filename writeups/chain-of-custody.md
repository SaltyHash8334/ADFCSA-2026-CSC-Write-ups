# Chain of Custody — RSA-CRT fault to factor, ECDSA nonce lattice, then HKDF into the seal

| | |
|---|---|
| **Competition** | ADF CSA Cyber Skills Challenge 2026 (CSC) |
| **Mission** | The Final Broadcast |
| **Category** | Cryptography (CA) |
| **Difficulty** | Expert · 340 pts |
| **Target** | `10.1.171.169:1337` — Brackwater CX-7 custody co-processor (raw line-oriented TCP) |
| **Flag** | `FLAG{cx7_crt_fault_lll_0a46584d08f800f3}` |

**Print edition:** [`pdf/chain-of-custody.pdf`](../pdf/chain-of-custody.pdf)


## TL;DR

The CX-7 co-processor wraps its custody key in four stacked protection layers, and the recovered
operator-manual excerpt documents exactly the two weaknesses needed to peel them. A `sign-diagnostic`
fault-injection path produces a faulty RSA-CRT signature, and one `gcd` between it and the correct
signature factors the 2048-bit modulus. The recovered RSA key unwraps the AES-GCM key guarding the
attestation log, whose 70 P-256 signatures carry truncated nonces (top 8 bits zero) — a Hidden
Number Problem that a dimension-72 lattice solves for the custody scalar. Fed through
HKDF-SHA256, that scalar derives the seal key that decrypts `custody_seal.bin` to
`FLAG{cx7_crt_fault_lll_0a46584d08f800f3}`.

## The brief

> A Brackwater CX-7 custody co-processor came back from a Relay site before The Broadcaster could
> wipe it. The appliance manages a custody key that authorises access to sealed records; work
> through the cryptographic protection layers and recover that custody key. The appliance supports
> diagnostic signing operations in addition to its standard interface. Access: a TCP connection to
> the device on port 1337 (isolated network). Evidence bundle: `appliance_public.pem`,
> `sealed_attestation_log.bin`, `custody_seal.bin`, `CX7_operator_manual_excerpt.pdf`.

**Flag format:** `FLAG{recovered_custody_key}` · **Skills:** RSA-CRT fault injection, Bellcore attack, ECDSA HNP, HKDF, AES-GCM

## What we were looking at

| Item | Detail |
|---|---|
| Target | `10.1.171.169:1337` (raw line-oriented TCP, no banner) |
| Service | Brackwater CX-7 custody co-processor — `sign-normal` and `sign-diagnostic` verbs |
| Supplied artefacts | `appliance_public.pem`, `sealed_attestation_log.bin`, `custody_seal.bin`, `CX7_operator_manual_excerpt.pdf` |
| Credentials | None — interaction is the two signing verbs over an isolated network |

The CX-7 is the appliance that locks sealed records behind a single custody key. We had an
evidence bundle and a live diagnostic interface, and the operator manual turned out to be an attack
plan in disguise: its three sections map one-to-one onto the three protection layers. The
line-framed service has no banner and answers `ERROR unknown command` to anything it does not
recognise, so protocol discovery was a matter of reading the manual's exact vocabulary rather than
fuzzing blindly.

## Attack chain at a glance

```text
 [1] sign-diagnostic <msg> fd    one normal + one faulty raw-RSA signature over SHA256(msg)
      │  Bellcore: gcd(sig_ok^e − m, sig_fault^e − m) = p  →  factor the 2048-bit modulus
      ▼
 [2] Recovered RSA key           unwraps a 256-byte RSA-OAEP-SHA256 blob in
      │  sealed_attestation_log.bin
      ▼
 [3] GCM container               AAD = magic15 · nonce(16) · tag(16) · ct
      │  → 70 P-256 ECDSA signatures, no r repeats, but k < 2^248
      ▼
 [4] HNP lattice (dim 72)        recovers d_A ; verify d·G == Q
      ▼
 [5] HKDF-SHA256                 IKM = d_A · salt "CX7-CUSTODY" · info "custody-seal-key-v1"
      └─▶ custody_seal.bin (AAD magic16 · nonce · tag · ct)
          FLAG{cx7_crt_fault_lll_0a46584d08f800f3}
```

## Reconnaissance

1. Probe the verbs documented in the manual.

```text
sign-normal <hexmsg>            -> 512 hex chars (raw RSA signature)
sign-diagnostic <hexmsg> fd     -> 512 hex chars (faulty signature)
```

**Read:** two commands, distinguished by a trailing control byte; `fd` is the diagnostic token.

2. Verify the normal signature's representative.

`sign-normal` over `4142434445464748…` verified as `sig^e mod N == SHA256(msg)`.

**Read:** the manual's "RSA-2048 raw modular exponentiation, no padding" means the 32-byte SHA-256
digest *is* the message representative — no PKCS#1 encoding to strip before factoring.

3. Inventory the bundle.

| File | Layout |
|---|---|
| `appliance_public.pem` | two keys: RSA-2048 (attestation) and P-256 ECDSA (custody log) |
| `sealed_attestation_log.bin` | 20,801 bytes: `CX7-CUSTODY-LOG` magic, `0x01 0x00`, a 256-byte RSA-OAEP blob, then an AES-GCM container |
| `custody_seal.bin` | 88 bytes: 16-byte `CX7-CUSTODY-SEAL` magic + 72-byte GCM container |

**Read:** two sealed blobs, both AES-GCM; the log is opened with the RSA key, the seal with a key
derived from something the log must contain.

## The investigation

### Hypothesis 1 — the diagnostic fault is a usable Bellcore oracle

The manual states *"Control byte 0xFD activates single-half CRT fault injection mode."* A faulty
CRT exponentiation returns `s'` such that `s'^e ≡ m (mod p)` but not `(mod q)`, so
`gcd(s − s', N)` is a non-trivial factor of `N` — the classic Bellcore attack exposed as a feature.
The key inference was that the fault had to be *usable*: a fault attack needs two signatures over
the same message, so `sign-normal` and `sign-diagnostic` had to share the digest. Verifying
`sig^e == SHA256(msg)` confirmed the raw, unpadded representative and made the `gcd` valid
immediately.

### Hypothesis 2 — the log exists to carry the ECDSA material

The seal key derives from an ECDSA scalar, not the RSA key, so the RSA layer had to hand over ECDSA
material. The decrypted log being nothing but 70 signatures confirmed it. No `r` repeats (ruling
out nonce reuse in one pass), but each nonce has its top 8 bits zero — the same construction as the
campaign's *Rubber Stamp* — leaking 8 bits per signature, another Hidden Number Problem.

### Hypothesis 3 — the seal key is `HKDF(d_A)`, not a stored secret

The manual gives the derivation: `HKDF-SHA256(IKM = d_A as 32-byte big-endian,
salt = "CX7-CUSTODY", info = "custody-seal-key-v1")`. Recovering `d_A` therefore *is* recovering the
seal key, which is why the log of signatures existed in the first place.

This is the key structural inference: the RSA layer's only job was to unlock the log, and the log's
only job was to leak `d_A` through its nonces. Once we understood that the seal key was *derived
from* an ECDSA scalar rather than stored, the path became a foregone conclusion and the remaining
work was mechanical.

## What didn't work

| Attempt | Result | What it ruled out |
|---|---|---|
| Blind protocol fuzzing | `ERROR unknown command` on guesses | The manual's nouns are the protocol spec |
| `0xfd` (lowercase) as control byte | Silently behaved as normal signing | Only `fd` / `0xFD` and a bare third token are accepted |
| Deriving the GCM layout from lengths alone | 88−16=72 did not fit 16+16+40 | Length arithmetic is ambiguous; the tag check is the oracle |
| Assuming nonce reuse from the log | No `r` repeats across 70 records | The leak is truncation, not reuse |
| Sweeping the wrong nonce leak size | No candidate returned | The correct `L=8` hits immediately; the sweep is self-verifying |

The pattern: every stage had a definitive oracle (the `gcd`, the GCM tag, `d·G == Q`) and every
wrong turn was a shortcut that skipped the oracle. Using those oracles instead of guessing is what
made each layer fall cleanly.

## The breakthrough

Recognising that the diagnostic fault byte and the signed log are a single chain was the decisive
step. The fault gives the RSA key that unlocks the log, and the log's truncated nonces give the
ECDSA key that derives the seal key — neither half is enough alone. Equally decisive was treating
file structure as a puzzle with a definitive oracle: rather than guessing the GCM field order from
lengths, we tested candidate splits against the authentication tag, where one success is
cryptographic proof and a wrong layout cannot pass.

The GCM tag was doing double duty: it told us when the derived key was right, and it told us when
our guess at the container's field order was wrong. A container whose nonce/tag/ciphertext split is
guessed incorrectly can never produce a valid tag, so every layout hypothesis was either disproven
in one attempt or proven beyond doubt — there was no middle ground to argue about.

## Exploitation

### Step 1 — Bellcore fault → factor the RSA modulus

```python
sn = cmd('sign-normal ' + msg.hex())
sf = cmd('sign-diagnostic ' + msg.hex() + ' fd')
p  = gcd(int(sn,16) - int(sf,16), N)      # 1024-bit factor on the first attempt
```

With `p`, `q = N // p`, `d = e⁻¹ mod φ(N)` the attestation key is fully recovered (verified: the
normal signature still verifies as `SHA256(msg)`).

### Step 2 — unwrap and decrypt the attestation log

The header is 17 bytes (`CX7-CUSTODY-LOG` + version + flags); the next 256 bytes are the RSA-OAEP
(SHA-256) wrapped 32-byte AES key:

```
wrapped key = 426e6523c9f8b381e4f856f0150ba0dc8df1d9699f10258d5e10acd507615857
```

The remaining 20,528 bytes are a GCM container, laid out by testing candidate splits against the
tag check (a valid tag is unambiguous):

```
AAD = b"CX7-CUSTODY-LOG"        (15-byte magic)
nonce = next 16 bytes
tag   = next 16 bytes
ct    = remainder (20,496 bytes)
```

### Step 3 — HNP lattice recovers the ECDSA scalar

For each signature `k_i = A_i·d + B_i (mod n)` with `A_i = r_i/s_i`, `B_i = z_i/s_i`, and
`0 < k_i < 2^248`, build the integer lattice (dimension `m+2`) with rows `n²·e_i`,
`(n·A_1 … n·A_m, B, 0)` and `(n·B_1 … n·B_m, 0, n·B)`, then reduce and accept a row whose tail is
`±n·B` with `row[m]` divisible by `B`, requiring `d·G == Q` on both coordinates.

```
L 8  m 70  dBits 256  row 1  time 0.5s
FOUND d = 0xa1e0ffd0681c138558a578ad40fdebe445742e1d77ac0ff128d81a12bd466a83
```

### Step 4 — HKDF and the custody seal

```python
ikm  = d.to_bytes(32, 'big')
key  = HKDF-SHA256(ikm, salt=b"CX7-CUSTODY", info=b"custody-seal-key-v1", L=32)
# key = 477a7c65954e667c4866500430d7643fe7dbf3bae38bed7634632e4786b63cdb
```

`custody_seal.bin` is `magic(16) ‖ nonce(16) ‖ tag(16) ‖ ct(44)` with the magic as AAD:

```
FLAG{cx7_crt_fault_lll_0a46584d08f800f3}
```

## Capturing the flag

```text
FLAG{cx7_crt_fault_lll_0a46584d08f800f3}
```

We validated it by the AES-GCM tag: the seal plaintext only decrypts when the derived key is
correct, and a wrong `d_A` (or a wrong HKDF parameter) fails the tag check rather than producing a
plausible-looking string. The flag also matches the brief's `FLAG{recovered_custody_key}` shape.

## How we solved it — reasoning

- **The manual was the attack plan.** Diagnostic `0xFD` (RSA fault), the HKDF parameters (final
  seal), and the key parameters (which primitive guards what) map one-to-one onto the layers.
- **Protocol discovery over brute force.** The manual's exact nouns plus the observed argument
  shape (`<hexmsg> <ctl>`) gave the syntax in two probes; `0xfd` vs `0xFD` was the subtle parse
  trap.
- **The derivation graph told us what the log had to contain** before we opened it: the seal key is
  tied to the ECDSA scalar, so the RSA layer had to hand over ECDSA material.
- **Every stage was checked independently** — `p·q == N`, recovered RSA key reproduced signatures,
  all 70 ECDSA signatures verified, `d·G == Q`, and the GCM tag validated before the plaintext was
  trusted.

The chain-of-custody metaphor is literal: each layer hands the next a key, and the derivation graph
— RSA → log → ECDSA → HKDF → seal — is the actual custody chain the appliance enforces. The manual's
three sections were the map. The diagnostic control byte told us the RSA layer would fault; the
HKDF parameters told us the final seal derives from an ECDSA scalar; the key parameters told us
which primitive guarded which blob. Reading the manual as an attack plan, rather than as
documentation, is what turned four apparently independent artefacts into one linear solve.

## Traps and gotchas

- **`0xfd` is parsed as an invalid control** and silently behaves as normal signing — only `fd` /
  `0xFD` (and a bare third token) trigger the fault.
- **A 16-byte nonce is unusual**, and `88 − 16 = 72` did not fit a 16-byte-nonce split — the tag
  check, not length arithmetic, resolved the layout.
- **The wrong leak size returns no candidate** rather than a wrong key, so the `L` sweep is
  self-verifying but also silently empty on a miss.
- **The OAEP blob is SHA-256 OAEP**, not the SHA-1 default some libraries assume — unwrapping with
  the wrong hash fails the padding check.

## Defending against this

- **Remove the diagnostic fault-injection path from production.** A live interface that returns a
  correct and a faulty CRT signature over the same digest hands over the RSA factorisation via one
  `gcd` — the diagnostic mode belongs in a test bench, never behind a network socket.
- **Use full-width random nonces** (RFC 6979 or hardware RNG) for ECDSA; truncating the nonce is
  the nonce-leak primitive that the lattice needs.
- **Derive the seal key from a KMS-held secret**, not directly from a private scalar that a signed
  log can leak; and authenticate containers with AEAD tags so any layout ambiguity is resolved by
  the tag, not by guesswork.
- **Gate the diagnostic verbs behind authentication** and log every invocation, so a fault oracle
  cannot be harvested anonymously.

## Appendix — key commands

```text
sign-normal 4142…                      # normal raw-RSA signature over SHA256(msg)
sign-diagnostic 4142… fd               # faulty signature -> gcd(s-s', N) factors N
python3 /tmp/fault.py                  # Bellcore factor + key reconstruction
python3 /tmp/hnp.py                    # LLL HNP: L=8, m=70 -> ECDSA d_A
python3 hkdf_seal.py                   # HKDF(d_A) -> AES-256-GCM -> FLAG
```

The evidence bundle's sizes were a puzzle in their own right. The custody seal was 88 bytes: 16
bytes of magic left 72, which does not fit a 16-byte nonce plus 16-byte tag plus a whole number of
AES blocks — but a 16-byte nonce, 16-byte tag and 44-byte ciphertext does. Rather than trusting that
arithmetic, we let the GCM tag adjudicate across a small matrix of candidate layouts and AAD
choices. One success is cryptographic proof, no plaintext assumptions needed, which is why the odd
16-byte nonce never became a false lead.

## Tags

`rsa-crt`, `bellcore`, `fault-injection`, `ecdsa`, `hnp`, `lll`, `lattice`, `hkdf`, `aes-gcm`, `cryptography`

---

*Evidence provenance: this write-up reconstructs the engagement on the original CSC lab instance
(`10.1.171.169:1337`), which expired at the end of the event; transcripts are the ones captured
during the solve. The challenge has since been re-published on the ADFCSA 2026 Write-Ups board.*
