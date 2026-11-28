# Field Day — biased ECDSA nonces, a lattice, and the exact directive string

| | |
|---|---|
| **Competition** | ADF CSA Cyber Skills Challenge 2026 (CSC) |
| **Mission** | The Final Broadcast |
| **Category** | Cryptanalysis (CA) |
| **Difficulty** | Expert · 340 pts |
| **Target** | `attest-gw-01:8765` — Verdant Furrow attestation service (HTTP API) |
| **Flag** | `FLAG{5175cbfcc3b1d5b264756cbe26c4b118fb6b15771769a17315f0126fe7a2adf1}` |

![Challenge brief](../assets/field-day.png)

## TL;DR

The attestation service publishes an ECDSA verification key and exposes a signing oracle whose
per-signature nonce is biased (`k < 2^250`, top ~6 bits always zero). That bias turns every
signature into a Hidden Number Problem instance, and a lattice reduction over ~90 samples recovers
the private key. But the key was only half the challenge: `/authorize` silently verifies a **fixed
directive string** (`fleet-master-override`) rather than the submitted message. With the key
recovered we forged a fresh-nonce signature over that exact string and received the credential:
`FLAG{5175cbfcc3b1d5b264756cbe26c4b118fb6b15771769a17315f0126fe7a2adf1}`.

## The brief

> Verdant Furrow Robotics runs a fleet of field robots whose attestation fabric The Broadcaster has
> folded into the Signal Grid. You hold operator access to the field-operations network, and the
> taskforce wants the fleet's master authorisation pulled before zero. The attestation service on
> attest-gw-01 accepts firmware attestation requests and publishes its verification key, while a
> separate endpoint gates fleet-master authorisation. Obtain the fleet-master authorisation
> credential from the service.

**Flag format:** `FLAG{hex_string}` · **Skills:** ECDSA, Hidden Number Problem, lattice reduction, exact-string oracle

## What we were looking at

| Item | Detail |
|---|---|
| Target | `attest-gw-01:8765` (HTTP API) |
| Service | Four routes: `GET /health`, `GET /public-key`, `POST /sign`, `POST /authorize` |
| Supplied artefacts | None — operator access to the service only |
| Credentials | Operator access (unauthenticated API surface) |

The story is a field-robot attestation fabric. The service gives us a signing oracle and its public
verification key, and gates the fleet-master credential behind `/authorize`. There were two
independent blockers to separate: recovering the private key from the biased nonces, and discovering
the exact directive string that `/authorize` compares against. The decisive work was proving which
of the two we were actually hitting at each stage, rather than assuming.

The two blockers were independent, and the solve depended on keeping them separate in our heads.
The biased nonce is a pure cryptanalysis problem — gather signatures, build a lattice, recover `d`
— and it is provable offline before any interaction with `/authorize`. The directive is a pure
oracle problem — a fixed string compared in code that no amount of signing can substitute for.
Confusing the two was the trap: a solver who recovered `d` and then kept submitting valid signatures
over wrong messages would read a wall of `401`s as "my key is wrong" and go back to the lattice,
when the key was fine and the string was the missing piece.

## Reconnaissance

1. Map the four routes.

```text
GET  /health      -> {"status":"ok"}
GET  /public-key  -> {"public_key":"04<X><Y>"}   (secp256k1 uncompressed point Q)
POST /sign        -> {"message":m,"r":"<64hex>","s":"<64hex>"}
POST /authorize   -> 401 {"error":"unauthorized"} until directive + signature are correct
```

**Read:** a `/sign` output verifies offline against `/public-key` with secp256k1 + SHA-256,
confirming the scheme.

2. Characterise `/authorize` behaviour.

`/authorize` performs real EC math (≈180 ms per request); malformed bodies are rejected
(non-string `r`/`s` → `400 invalid input`).

**Read:** the handler reads `data["r"]` after an `if not data` guard — a truthy non-dict body (e.g.
`"abc"`, `123`, `true`) returns `500`, while falsy values (`false`, `[]`, `{}`, `null`, `""`) return
`401`.

## The investigation

### Hypothesis 1 — the message field is what gets signed

ECDSA signs `s = k⁻¹(z + r·d) mod n`. If `k` is bounded — here `k < 2^250` — each signature gives
`k_i ≡ (z_i·s_i⁻¹) + (r_i·s_i⁻¹)·d (mod n)` with `0 ≤ k_i < 2^250`, a Hidden Number Problem.
Recovering `d` should be enough to forge a signature over the directive — but we first had to find
out what the directive actually was.

### Hypothesis 2 — `/authorize` verifies the submitted message (rejected)

We had a valid signature over `"hello"` and the server still answered `401`. Two explanations were
possible: the message is wrong, or the key/digest is wrong. We settled it by verifying our
signature *locally* with the `ecdsa` library against the exact `/public-key` — it returned `True`.
A cryptographically valid signature rejected by the verifier means the server is hashing something
other than the submitted message.

### Hypothesis 3 — the directive is a fixed string

The decisive test: we submitted the **server's own `/sign(M)` output** for various candidates. If
`message` were hashed, `/sign(M)`'s signature would be accepted for that `M` — it never was.
Conclusion: `/authorize` verifies a fixed directive and the `message` field is at most a display
value. The only unknowns left were `d` and the literal directive.

### Hypothesis 4 — the directive is enumerable once the key is held

With `d` recovered, every candidate directive could be signed with a fresh unbiased nonce and
`/authorize` used as a yes/no oracle. The structured family `fleet-master-<verb>` is small, and the
candidates `fleet-master`, `authorization`, `grant` and `directive` were tried and rejected before
`override` hit. This inversion is worth noting: the "guess the secret string" step looks hopeless
until the key recovery turns it into an authenticated oracle that answers each guess in one
request.

## What didn't work

| Attempt | Result | What it ruled out |
|---|---|---|
| Detect nonce bias via `r`-collision hunts | Nothing | A ~6-bit bias is invisible to collision tests |
| Detect bias via bit-length histograms of `r` | Nothing (x-coord always ~256 bits) | Only the lattice proves the bias |
| Submit valid signature over an arbitrary message | `401` | `/authorize` ignores the submitted message |
| Guess directive: `fleet-master`, `authorization`, `grant`, `directive` | All `401` | The structured family is `fleet-master-<verb>` |
| Reuse a recovered key across a lab reset | `d·G` no longer matched | The key rotates per instance; re-recover after reset |

The pattern: two independent blockers, and every failure was us testing the wrong one. What finally
changed our approach was turning two unknowns into a search space: sweep the assumed nonce bound in
the lattice until a candidate verified against `/public-key`, then use `/authorize` as a yes/no
oracle over `fleet-master-<verb>` candidates once `d` was in hand.

## The breakthrough

Separating the two gates was the crack. Recovering `d` from the biased nonce was necessary but not
sufficient: `/authorize` silently compares against a fixed string, so a valid signature over
anything is useless until the directive literal is known. The string was not `fleet-master`,
`authorization`, `grant` or `directive`; the structured family is `fleet-master-<verb>`, and
**`override`** was the hit. The second half of the breakthrough was realising why an earlier
"no bias" conclusion was wrong: a ~6-bit nonce bias is invisible to collision hunts and bit-length
histograms — only lattice reduction exposes it, which is why the bound sweep, not a statistical
test, was the only instrument that could settle it.

## Exploitation

### Step 1 — collect a signature corpus

```python
# sign >= 80 distinct messages, record (r, s, z=sha256(message) mod n)
sigs=[(int(j["r"],16), int(j["s"],16), int(hashlib.sha256(m.encode()).hexdigest(),16)%n) ...]
```

### Step 2 — recover the key (LLL / BKZ)

```python
M[i,i]=n; M[m,i]=c_i; M[m+1,i]=(-b_i) % n; M[m,m]=1; M[m+1,m+1]=1<<250
LLL.reduction(M)
# candidate k0 = row[m] % n ; d = (s0*k0 - z0) * r0^-1 mod n ; accept iff d*G == Q
```

Try bounds `2^252 … 2^248`; the correct one yields a `d` that verifies against `/public-key`. In
this session BKZ-25 with `m=128` recovered it in seconds; plain LLL over 90 samples also works.

### Step 3 — forge the directive and authorise

```python
msg = "fleet-master-override"          # the gate: an exact string, not a free choice
r,s = signd(msg)                       # fresh unbiased k
POST /authorize {"message":msg,"r":r,"s":s}
# -> 200 {"token":"FLAG{5175cbfcc3b1d5b264756cbe26c4b118fb6b15771769a17315f0126fe7a2adf1}"}
```

## Capturing the flag

```text
{"token":"FLAG{5175cbfcc3b1d5b264756cbe26c4b118fb6b15771769a17315f0126fe7a2adf1}"}
```

We validated it by confirming the response was a `200` (not the `401` a wrong directive or key
produces) and that the token matches the brief's `FLAG{hex_string}` format — 64 lowercase hex
characters.

## How we solved it — reasoning

- **Evidence correlation first.** A locally-verified signature still rejected by `/authorize` meant
  the server hashes something other than the submitted message — the key was not the blocker, the
  directive was.
- **Negative results as evidence.** Submitting `/sign(M)`'s own output for the same candidates never
  being accepted proved the `message` field is at most a display value.
- **The unknown directive became a search space.** A fixed message plus a yes/no oracle turned a
  guess into an enumeration over `fleet-master-<verb>`, with `override` the hit.
- **Why "no bias" was wrong.** The ~6-bit bias is invisible to `r`-collision and bit-length tests;
  only lattice reduction proves it, which is why the challenge insisted on it.
- **Reset caveat.** The private key was not stable across lab resets — always re-fetch `/public-key`
  and re-verify `d·G == Q` after a rebuild.

The decisive reasoning was separating the two blockers and proving which one we were hitting. A
valid signature over `"hello"` still returned 401, which left two explanations: the message is
wrong, or the key/digest is wrong. Verifying our signature locally against the exact `/public-key`
returned True, so the key was right and the message was wrong. That one local check collapsed the
search space from "recover a key and guess a string" to "guess a string", and the subsequent
negative results — submitting the server's own `/sign(M)` output never being accepted — proved the
`message` field is at most a display value.

## Traps and gotchas

- **A valid signature is not enough.** `/authorize` ignores the submitted message; forge over the
  exact directive literal or you get `401` no matter how good the signature is.
- **The nonce bias is invisible to naive tests.** `r` is always ~256 bits; only the lattice sees the
  missing top bits.
- **The key rotates per instance.** Re-recover over the new instance (`BKZ-25, m=128, L=4`) after a
  lab reset rather than reusing a stale key.
- **The truthy/falsy body quirk** (500 vs 401 on non-dict JSON) is a fingerprint of the
  `if not data` guard — a useful oracle, but easy to misread as a crash.
- **A ~6-bit bias is invisible to naive tests.** `r` is always ~256 bits; only the lattice sees the
  missing top bits, so a bound sweep — not a statistical test — is the only way to establish it.
- **The key rotates per instance.** Always re-fetch `/public-key` and re-verify `d·G == Q` after a
  lab reset; a stale key produces valid-looking signatures that the new verifier rejects.

## Defending against this

- **Use full-width unbiased nonces** (RFC 6979 or a hardware RNG) so every signature is a genuine
  uniform sample; truncating the nonce is the primitive the lattice needs.
- **Do not gate authorisation on an attacker-guessable fixed string.** Bind the credential to an
  authenticated identity and a server-side policy, not to a literal compared in code.
- **Separate the signing oracle from the authorisation decision.** A signing endpoint that hands out
  valid signatures over attacker-chosen messages is exactly what turns a key leak into a forgery.
- **Rate-limit `/sign`** so harvesting ~90 biased signatures is not a single cheap call loop.
- **Authenticate the authorisation decision against an identity**, not a literal string compared in
  code, so a recovered signing key cannot be pointed at a guessed directive.

## Appendix — HNP reduction

```text
k_i ≡ (z_i·s_i^-1) + (r_i·s_i^-1)·d  (mod n),   0 ≤ k_i < 2^250
M[i,i]=n ; M[m,i]=c_i ; M[m+1,i]=(-b_i) mod n ; M[m,m]=1 ; M[m+1,m+1]=1<<250
candidate k0 = row[m] % n ; d = (s0*k0 - z0) * r0^-1 mod n ; accept iff d*G == Q
```

The HNP reduction is self-verifying in a way a pure guess is not. Each candidate nonce yields a
candidate `d` via `d = (s0·k0 − z0)·r0⁻¹ mod n`, and that candidate is accepted only when `d·G`
matches the published `Q` on both coordinates. Because a wrong leak size returns *no* candidate
rather than a wrong key, sweeping the bound `2^252 … 2^248` is cheap and conclusive — the correct
bound produces exactly one `d` that verifies.

## Tags

`ecdsa`, `hnp`, `lattice`, `biased-nonce`, `bkz`, `secp256k1`, `cryptanalysis`, `attestation`

---

*Evidence provenance: this write-up reconstructs the engagement on the original CSC lab instance
(`attest-gw-01:8765`), which expired at the end of the event; transcripts are the ones captured
during the solve. The challenge has since been re-published on the ADFCSA 2026 Write-Ups board,
and the portal brief screenshot was captured from that board.*
