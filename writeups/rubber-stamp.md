# Rubber Stamp — ECDSA nonce leak to forged control signature, then a CBC padding oracle

| | |
|---|---|
| **Competition** | ADF CSA Cyber Skills Challenge 2026 (CSC) |
| **Mission** | The Final Broadcast |
| **Category** | Cryptanalysis (CA) |
| **Difficulty** | Expert · 340 pts |
| **Target** | `10.3.181.12:9000` — Tollwright TM-7 freight-seal terminal, `TW-ATTEST/2` line-framed JSON |
| **Flag** | `FLAG{e87af542e022f366ddc4285f9326331e869a04d6}` |

**Print edition:** [`pdf/rubber-stamp.pdf`](../pdf/rubber-stamp.pdf)


## TL;DR

The TM-7 endorses cargo manifests with secp256k1 ECDSA and releases its master clearance code only
through a controller maintenance path. Three weaknesses chain: the `SIGN` nonces are truncated
(top 8 bits zero — a Hidden Number Problem), `CONTROL` only proves key possession rather than
operator identity, and `UNSEAL` is a textbook CBC padding oracle. A lattice over ~80 harvested
signatures recovered the unit private key; signing the per-connection challenge entered maintenance
mode; and the padding oracle decrypted the sealed configuration byte-by-byte to
`FLAG{e87af542e022f366ddc4285f9326331e869a04d6}`.

## The brief

> Operation Cyber Muster has pulled a Tollwright TM-7 freight-seal terminal out of a joint
> port-authority raid — the dockside appliance that endorses cargo manifests at berth handover —
> and parked it, powered on, on an isolated analysis bench. These seals are the rubber stamp The
> Broadcaster's people lean on to wave forged consignments straight through the lane, and this unit
> still holds the master clearance code. The terminal only surrenders it through a privileged
> controller maintenance path. Everything recovered in the raid is yours. The unit answers at
> `{target-ip}`, TCP port 9000, speaking its native line-framed JSON protocol. Recover the master
> clearance code exactly as the unit prints it.

**Flag format:** `FLAG{master_clearance_code}` · **Skills:** ECDSA, Hidden Number Problem, lattice reduction, CBC padding oracle

## What we were looking at

| Item | Detail |
|---|---|
| Target | `10.3.181.12:9000` (raw TCP, line-framed JSON, one request/one reply per line) |
| Service | Tollwright TM-7 freight-seal terminal, firmware `TW-ATTEST/2` |
| Supplied artefacts | firmware/service source and build files, runtime config, operator handbook, examiner field notes, one captured bench session |
| Credentials | None — no login; authorisation is a proof-of-key challenge |

The TM-7 is the dockside appliance that endorses cargo manifests at berth handover, and its master
clearance code is the "rubber stamp" that waves forged consignments through without inspection. We
had the full source and config recovered in the raid, which made this a source-reading exercise:
the three cryptographic primitives in the firmware are each just weak enough to be turned against
the others. The bench was isolated — no internet, no other hosts — so every interaction went over a
single long-lived TCP connection to port 9000.

## Attack chain at a glance

```text
 [1] SIGN ×200 over one connection    nonce = sha256(seed ‖ 0x00 ‖ manifest) mod 2^(256−8)
      │  top byte of k is always zero  →  Hidden Number Problem
      ▼
 [2] LLL lattice (dim 82)              recovers the unit private key ; d·G == INFO pubkey
      ▼
 [3] CONTROL challenge signed  proves key possession
      │  (SIGN_TAG ≠ CONTROL_TAG blocks replay of the captured stamp)
      ▼
 [4] UNSEAL                            CBC padding oracle over IV' ‖ ct_i
      │  "seal intact" vs E07 bad padding ; 6,176 queries
      └─▶ 3-block sealed master configuration
          FLAG{e87af542e022f366ddc4285f9326331e869a04d6}
```

## Reconnaissance

1. Connect and observe the boot animation, then send `INFO`.

```text
$ nc 10.3.181.12 9000
+--------------------------------------------------+
|   TOLLWRIGHT  TM-7  ·  Freight Seal Terminal     |
|   fw TW-ATTEST/2        (c) 1998 Tollwright Ltd   |
|   berth handover: cargo manifest endorsement     |
|   POST ok   entropy: HRNG-A   link: UP           |
+--------------------------------------------------+
type {"cmd":"INFO"} for status
```

**Read:** a ~5 s cold-boot animation streams before the first protocol reply; the unit speaks only
after you do.

2. Map the command set (from `config/attestation.conf`): `INFO` (identity + public key), `STATUS`
(base64 sealed config), `SIGN` (ECDSA endorsement), `CONTROL` (maintenance mode), `UNSEAL`
(maintenance-only integrity check).

```text
> {"cmd":"INFO"}
< {"ok":true,"proto":"TW-ATTEST/2","pubkey":"0406ba6087...038a92","curve":"secp256k1",...}
> {"cmd":"STATUS"}
< {"ok":true,"sealed":"l8WTkLT/v/9SQrHI5AzOMG9ds4guhik/vPO9pEoKd6o5s6boACT2DsV0J2gA6cHgNcMLl2h45BONcJpwJhjF9w==","note":"maintenance channel required"}
```

**Read:** the sealed blob is 64 bytes — `IV(16) ‖ ct(48)` — three plaintext blocks, i.e. a clearance
code of roughly 48 characters.

## The investigation

### Hypothesis 1 — the nonce is deterministic but safe

The firmware derives stamping nonces with `stamp_nonce()`:

```python
def stamp_nonce(seed, manifest, zero_bits):
    k = int.from_bytes(hashlib.sha256(seed + b"\x00" + manifest.encode()).digest(), "big")
    k %= (1 << (256 - zero_bits))      # TW_L env, default 8
    return k or 1
```

A deterministic nonce is normally fine (RFC 6979), and `sha256(seed ‖ 0x00 ‖ manifest)` looks like
a KDF. The kill is the modulo: it does not *hide* the nonce, it *truncates* it, forcing the top
`TW_L = 8` bits to zero, so `0 < k < 2^248`. The handbook spells it out ("HRNG-A … does not
populate a full machine word") and the field notes add that the stamp values "did not sit the way
genuinely random ones should". Every signature then satisfies `k = s⁻¹(z + r·d) mod n` with `k`
known to lie in a short interval — a textbook Hidden Number Problem, and eight leaked bits per
signature is enough.

### Hypothesis 2 — replay a captured stamp into CONTROL (rejected)

The capture's E21 entry looked like a shortcut. But `verify_control()` checks an ECDSA signature
over `sha256("TW-CONTROL-v2\x00" ‖ challenge)` against the unit key, while stamps are signed over a
different domain tag. Re-presenting a stamp's own `r/s` fails because `SIGN_TAG ≠ CONTROL_TAG` —
the domain separation blocks replay, and nothing binds the check to an operator identity.

### Hypothesis 3 — recover the key by lattice, then use the oracle

That left the intended path: harvest many stamps, recover the private key with a lattice, sign the
control challenge, and then realise that `UNSEAL` returns `{"ok":true,"result":"seal intact"}` for
well-padded AES-128-CBC blocks and `E07: bad padding` otherwise — two distinguishable outcomes that
make it a padding oracle, not an access-control check. The examiner's note that replies "were not
always the same" was the tell.

## What didn't work

| Attempt | Result | What it ruled out |
|---|---|---|
| Nonce-reuse collision (two manifests → identical `k`) | ~2¹²⁴ work, infeasible | A 248-bit truncation collision is not the path |
| Recover `d` from the capture's single `r/s` pair | One signature, one unknown — no | No single-signature recovery exists here |
| Replay the captured stamp into `CONTROL` | Refused (`E21` decoy) | Domain separation (`SIGN_TAG` vs `CONTROL_TAG`) blocks replay |
| Attack the seal key directly | `os.urandom(16)` at boot, never leaves process | The seal key is unreachable; only its oracle is reachable |
| Fire the lattice at the live unit first | Untrusted short vector | Needed a synthetic unit to validate the matrix first |

The pattern: every shortcut assumed the author left a replay or a leak in the obvious place. The
author had anticipated each one and left decoys. What finally changed our approach was reading the
`unseal_ok()` source — the comment claimed "one undifferentiated error for every malformed/invalid
case", but the code returns "seal intact" on success, so the error is not undifferentiated at all.

## The breakthrough

The one thing that cracked it was noticing the two halves are not independent. The nonce leak gets
us the *ability* to enter maintenance mode, but maintenance mode alone only returns "seal intact" —
the flag is reachable only by realising `UNSEAL` is an oracle rather than an access-control check.
Read the source, and every "undifferentiated" error is a bit. Separately, we never fired the
lattice at the target first: we generated a synthetic unit with a known key and the same
truncated-hash nonce rule, ran the exact attack code against it, and watched LLL recover the key at
`m = 60` before touching the live unit.

## Exploitation

### Step 1 — harvest 200 stamps over one connection

```python
for i in range(200):
    m = f"MANIFEST {5000+i}: cargo endorsement request {i:04d}"
    r = c.sign(m)          # {"ok":true,"r":...,"s":...,"z":...}
```

200 distinct manifests, one connection, 4.1 s total — the boot animation is paid only once.

### Step 2 — lattice HNP recovers the unit key

For `m` samples with `A_i = r_i·s_i⁻¹ mod n`, `B_i = z_i·s_i⁻¹ mod n`, build the lattice whose
relevant row encodes the target `w = (n·k_1, …, n·k_m, B·d, n·B)`:

```python
M, B = build(samples, m=80, L=8)
LLL.reduction(M, delta=0.99, eta=0.501)
for d in candidates(M, B):        # rows with tail ±n·B  ->  d = row[m]/B
    if d * G == pubkey_point:     # verify against INFO's public key
        print("KEY FOUND:", hex(d))
```

```
$ python3 lattice.py samples.json 80 8 20
[*] samples=200 m=80 L=8 block=20
[*] LLL 0.9s
KEY FOUND: 0x42e1120d6344d5a8db34c1fb166b3dcd6a3ccb48a38ad13339e35dca30167fce
```

The candidate is accepted only after both coordinates of `d·G` match the published public key —
a lattice can return a plausible short vector that is not the key.

### Step 3 — sign the CONTROL challenge

```python
challenge = bytes.fromhex(c.control_challenge()["challenge"])
digest = sha256(b"TW-CONTROL-v2\x00" + challenge).digest()
sig = SigningKey.from_secret_exponent(d).sign_digest(digest, sigencode=sigencode_string)
assert c.control_auth(f"{r:064x}", f"{s:064x}")["mode"] == "controller"
```

```
CONTROL auth -> {'ok': True, 'mode': 'controller'}
```

We cross-checked that the recovered `d` is the *live* unit key (not the exhibit's): it reproduces
the captured `z` for any manifest, and a freshly computed stamp verifies under the `INFO` pubkey.

### Step 4 — padding oracle on the sealed configuration

Query `IV' ‖ C_i`; the oracle reports whether `D(C_i) ⊕ IV'` has valid PKCS#7 padding, which pins
`D(C_i)` byte by byte (for `pos < 15`, force `P'[pos+1..15] = pad` and sweep `IV'[pos]`,
cross-checking by flipping the byte to the left so a coincidental short padding is rejected).

```python
D = recover_block(oracle, C_i)                  # 16 · ~130 queries per block
plain += bytes(a ^ b for a, b in zip(D, prev))  # prev = IV for block 1, else C_{i-1}
```

```
[*] sealed blob 64 bytes -> IV + 3 ct blocks
[*] sanity: original blob intact? True
[*] block 1/3 ... partial: b'FLAG{e87af542e02'
[*] block 2/3 ... partial: b'FLAG{e87af542e022f366ddc4285f932'
[*] block 3/3 ... partial: b'FLAG{e87af542e022f366ddc4285f9326331e869a04d6}\x02\x02'

[+] PLAINTEXT: FLAG{e87af542e022f366ddc4285f9326331e869a04d6}
[+] queries: 6176  time: 147.6 s
```

## Capturing the flag

```text
FLAG{e87af542e022f366ddc4285f9326331e869a04d6}
```

The trailing `\x02\x02` is PKCS#7 padding; stripping it leaves the master clearance code. We
validated it by re-reading `STATUS` and confirming the original blob decrypted intact (`original
blob intact? True`), and by the padding oracle itself — a wrong key or wrong ciphertext produces
`E07: bad padding` on every block, never a well-formed flag.

## How we solved it — reasoning

- **A truncated nonce is a nonce leak, not a hardening measure.** If `k < 2^(n−L)`, about `n/L`
  signatures plus a lattice recover the private key; with `L=8` on secp256k1 that is ~40–100
  signatures, cheap over one TCP connection.
- **Domain separation does not buy authorisation.** The tag stops stamp replay, but `CONTROL` is
  still "prove you hold the key" — and the key is recoverable from a side channel on the signing
  path.
- **Build confidence before touching the live unit.** The synthetic-unit run proved the matrix
  construction, the `n`-scaling trick and the candidate extraction before any live risk.
- **Every stage self-verifies.** `d·G == pubkey` (both coordinates) for the key; the app's own
  `STATUS` blob for the oracle; `z` recomputation to confirm the domain tag.

What made the whole solve tractable was the discipline of validating each stage against a
self-contained oracle before trusting its output. A lattice can return a plausible short vector
that is not the key, so the recovered `d` was accepted only after `d·G` matched the published
public key on both coordinates; the padding oracle was sanity-checked by re-reading `STATUS` and
confirming the original blob decrypted intact before any byte was trusted; and the domain tag was
confirmed by recomputing `z`, so the signature we minted was over exactly the digest the unit would
hash. None of these checks is optional — each catches the specific failure mode of the primitive it
guards.

## Traps and gotchas

- **The boot animation framing:** the unit sends nothing until you speak, and the first client hung
  90 s in `readline()` waiting for a reply that only ever follows a request. Send `INFO`, then read
  until the first JSON object with `"ok"`.
- **Sign with the same primitive the verifier uses** (`sign_digest` against `verify_digest`) rather
  than hand-rolling `z` — it removes an entire class of digest-truncation mismatch.
- **Do not reconnect between `CONTROL` and `UNSEAL`.** The controller flag and the seal key are
  per-connection/per-process respectively.
- **Re-read `STATUS` on the same process before running the oracle** — the sealed blob changes on
  every restart (fresh `seal_key` at boot).
- **Coincidental short padding:** when sweeping `IV'[pos]`, flip the byte to the left so a spurious
  valid padding is rejected rather than silently accepted.
- **The lattice can hand back a wrong short vector.** Always verify `d·G == Q` on both coordinates,
  and re-verify against a freshly recomputed stamp before spending oracle queries on a bad key.

## Defending against this

- **Use RFC 6979 deterministic nonces — or better, a hardware RNG** — and never truncate the nonce;
  truncation converts a signature into a Hidden Number Problem instance.
- **Replace the boolean integrity check with an AEAD** (e.g. AES-GCM) so an attacker who controls
  the ciphertext gets no valid/invalid distinction; if CBC must be kept, MAC-then-encrypt with a
  constant-time compare and emit a single undifferentiated error.
- **Bind maintenance authorisation to an identity**, not just key possession: enroll operator
  certificates and check the subject, so a recovered signing key alone cannot reach `UNSEAL`.
- **Rate-limit and audit the diagnostic surface** (`SIGN` volume) — 200 stamps over one connection
  is what made the lattice cheap; a per-operator quota would raise the cost sharply.

## Appendix — HNP lattice construction

```text
row i < m :  n^2 · e_i
row m     :  ( n·A_1, …, n·A_m ,  B ,  0 )
row m+1   :  ( n·B_1, …, n·B_m ,  0 , n·B )
```

(multiplying the usual rational `B/n` construction through by `n`), reduced with LLL
`delta=0.99, eta=0.501`; the target vector is `(n·k_1, …, n·k_m, B·d, n·B)`.

The sealed blob is only 64 bytes — `IV(16) ‖ ct(48)` — so the oracle ran over three blocks with
16 × ~130 queries each, 6176 queries total in 148 seconds at roughly 42 queries per second (one
line round-trip each). The whole attack rode a single long-lived connection, because the controller
flag and the seal key are per-connection and per-process respectively — reconnecting between
`CONTROL` and `UNSEAL` would have silently invalidated the session.

## Tags

`ecdsa`, `hidden-number-problem`, `lattice`, `lll`, `cbc-padding-oracle`, `secp256k1`, `cryptography`

---

*Evidence provenance: this write-up reconstructs the engagement on the original CSC lab instance
(`10.3.181.12:9000`), which expired at the end of the event; transcripts are the ones captured
during the solve. The challenge has since been re-published on the ADFCSA 2026 Write-Ups board.*
