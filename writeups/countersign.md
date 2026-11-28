# Countersign — forging a guest token with a SHA-256 length extension

| | |
|---|---|
| **Competition** | ADF CSA Cyber Skills Challenge 2026 (CSC) |
| **Mission** | The Grid Under Siege |
| **Category** | Cryptography (CA) |
| **Difficulty** | Proficient · 130 pts |
| **Target** | `http://10.4.79.214:8080` — Werkzeug/3.1.9 Python/3.11.17 |
| **Flag** | `FLAG{8271062be747980d6a80b631b6ad1cca}` |

![Challenge brief](../assets/countersign.png)

## TL;DR

Aphelion Groundworks' uplink command-authorisation gateway mints guest tokens at `GET /token`
and honours operations at `POST /exec`. The redacted source revealed that its "authenticator"
is not a message-authentication code at all: it is `sha256(appliance_seed ‖ params)`, the
canonical length-extension-vulnerable construction. Because the verifier hashes the
percent-decoded parameter string while the dispatcher parses the raw string with `parse_qs`
(last duplicate value wins), we extended a legitimate guest token with `&op=export_provisioning_key`,
brute-forced the redacted seed length (8 bytes), and the gateway handed back the fleet
provisioning key as `FLAG{8271062be747980d6a80b631b6ad1cca}`.

## The brief

> Aphelion Groundworks runs the uplink command-authorisation gateway for its satellite fleet —
> part of the Signal Grid — and that gateway now answers to The Broadcaster. Operators
> authenticate to it with a token issued from a self-service endpoint, and the taskforce has
> seized a redacted copy of the gateway source to work out how those tokens are made. Break the
> scheme the gateway trusts and make it hand over what it guards. Recover the fleet provisioning
> key; if you succeed, the gateway returns it in the form `FLAG{...}`. The gateway is running at
> `http://<ip>:8080`.

**Flag format:** `FLAG{32_lowercase_hex_characters}` · **Skills:** hash length extension, broken MAC, SHA-256, Flask request parsing

## What we were looking at

| Item | Detail |
|---|---|
| Target | `http://10.4.79.214:8080` |
| Service | Flask/Werkzeug gateway — two routes: `GET /token`, `POST /exec` |
| Supplied artefacts | `redacted_source.py` — an 81-line copy of the gateway source with the seed redacted |
| Credentials | None — a guest token is issued for free by the self-service endpoint |

The story is an uplink command-authorisation gateway for a satellite fleet: operators prove who
they are with a token, and the gateway gates the operations that actually steer the constellation.
We were handed the source with the appliance seed and its length redacted, and told only that the
fleet provisioning key is returned in `FLAG{...}` form if we can make the gateway believe we are
authorised for an operation no guest should be able to run. The attack surface was tiny — two
routes and an 81-line file — so the whole game was reading the authentication primitive correctly
rather than exploring a large service.

## Reconnaissance

1. Confirm the service and its surface.

```bash
$ curl -si http://10.4.79.214:8080/
HTTP/1.1 404 NOT FOUND
Server: Werkzeug/3.1.9 Python/3.11.17
```

**Read:** a stock Flask deployment; only the two routes named in the handout exist.

2. Pull a guest token from the self-service endpoint.

```bash
$ curl -s http://10.4.79.214:8080/token
{"authenticator":"0850b55d640618fec4cfd336e678d2ee016f5763b9143599c9ab715f629185f5",
 "params":"op=guest&uid=1001&ts=1795573699"}
```

**Read:** the token is a pair — a parameter string and a 32-byte hex "authenticator" over it.

3. Probe the protected route with the issued token.

`POST /exec` takes `{"params": ..., "authenticator": ...}` and answers `403 forbidden` for any
body whose tag does not verify.

**Read:** there is an authorisation check, and it is a hash over the parameter string.

## The investigation

### Hypothesis 1 — the authenticator is a proper HMAC

Our first assumption was that the gateway used a keyed hash (HMAC-SHA256) and that the attack
would have to be a key leak or a logic flaw elsewhere. Reading the source killed that model
immediately. The relevant block is:

```python
def _authenticate(payload: bytes) -> str:
    return _hash(_appliance_seed, payload)

def _hash(a: bytes, b: bytes) -> str:
    return hashlib.sha256(a + b).hexdigest()

def _verify(params: str, tag: str) -> bool:
    expected = _authenticate(unquote_to_bytes(params))
    return hmac.compare_digest(expected, tag)
```

The "authenticator" is `sha256(seed ‖ params)` — a plain hash of a secret prefix, not an HMAC.
That is the textbook length-extension setup: given `sha256(seed ‖ msg)` and a guess at the seed
length, an attacker can compute `sha256(seed ‖ msg ‖ padding ‖ append)` without ever knowing the
seed. The presence of `_secret_len = <REDACTED>` in the same block was the second tell: if the
intended bug were a key leak or a logic flaw, the seed length would not have been mentioned at
all. The author was telling us the length is the unknown we are meant to supply.

### Hypothesis 2 — extend the token to add an elevated operation

Extending the hash is only useful if the appended text actually changes what the gateway does.
Reading the dispatcher showed that it does — twice over. First, the op table lists elevated
operations that are never issued to guests. Second, the dispatcher builds its parameter dict as
`{k: v[-1] for k, v in parse_qs(params).items()}`, and `parse_qs` keeps the **last** duplicate key.
So a second `op=` parameter appended to a guest token silently overrides `op=guest`. The elevated
operation name is recoverable without guessing: the ops follow a `{verb}_{noun}` convention, and a
source comment states the redacted op is "export provisioning_key", giving `export_provisioning_key`.

### Hypothesis 3 — the encoding asymmetry lets the padding through

There was one remaining wrinkle. SHA-256 padding contains raw `0x80` and NUL bytes that cannot be
sent literally inside JSON. But the verifier and the parser disagree about *when* decoding
happens: `_verify` hashes `unquote_to_bytes(params)` (all `%XX` sequences decoded first), while
`parse_qs` splits on `&` and `=` in the **raw** string before decoding. Percent-encoding the
padding bytes therefore changes the bytes that get hashed without introducing any raw `&`/`=`
separators, so the extension padding does not corrupt parsing. This asymmetry is exactly what
makes the attack practical end to end.

## What didn't work

| Attempt | Result | What it ruled out |
|---|---|---|
| Treat the authenticator as HMAC-SHA256 | No key-derivation path found | The primitive is `sha256(seed‖msg)`, not HMAC |
| Percent-encode the *entire* forged payload | `400 unknown op` | The forged tag was accepted but the `&`/`=` separators were broken by over-encoding |
| Guess the seed value directly | Impractical (8 bytes) | Recovery by guessing the secret itself is not the path |
| Brute-force seed length from an arbitrary starting point | `403 forbidden` for every wrong length | The response code is a reliable oracle: 403 vs anything else |
| Assume the op name is "export_key" | Rejected on convention | The naming scheme is `{verb}_{noun}` → `export_provisioning_key` |

The pattern behind the failures was consistent: every wrong turn came from not reading the source
literally. The moment we stopped treating the hand-rolled hash as a black box and instead treated
it as *the* vulnerability, each step became mechanical. The `400 unknown op` intermediate was
especially valuable — a 400 (not 403) proved the forged tag had been accepted and only the
dispatch parsing was wrong.

## The breakthrough

The decisive observation was the name of the hash helper itself. `_hash(a, b) = sha256(a + b)`
used as an authenticator is instantly recognisable as the canonical length-extension setup, and
its coexistence with a redacted `_secret_len` in the same 81-line file meant the seed length —
not the seed — was the secret the solver was expected to supply. Once that clicked, the remaining
work was plumbing: a resumable SHA-256 to extend the digest, a careful encoder that leaves the
original parameter string and the appended `&op=...` literal while percent-encoding only the
padding block, and a one-request-per-length brute force. The seed turned out to be 8 characters,
so the whole bypass ran in seconds.

## Exploitation

### Step 1 — extend the digest with a resumable SHA-256

A valid token gives `h = sha256(seed ‖ msg)` with `msg = "op=guest&uid=1001&ts=…"`. We continue
the SHA-256 compression from that intermediate state over `append ‖ padding(total_len)`, where
`total_len = len(seed) + len(msg) + len(pad1)`. The trailing `&` is supplied by the appended text
itself, so the forged parameter string is `msg ‖ pad1 ‖ append` with `pad1` percent-encoded:

```python
append = b"&op=export_provisioning_key"
# forged payload sent to the server = msg + pad1 + append
# pad1 = the SHA-256 padding bytes, each %XX-encoded so they
#        reach the hash (unquoted) but never become raw & or = in parse_qs
```

### Step 2 — brute-force the redacted seed length

`_secret_len` is redacted, so the only unknown fed to the padding calculation is the seed length.
Each candidate length produces a different padding block and therefore a different digest, and the
response code distinguishes the correct one in a single request:

```
[L=  7] 403 {"error":"forbidden"}
[L=  8] 200 {"result":"FLAG{8271062be747980d6a80b631b6ad1cca}"}
```

The first non-403 response confirms the MAC bypass. A `400 unknown op` (seen earlier, when the
separators were mis-encoded) also proves `_verify` passed; with the correct encoding the dispatch
resolves to the elevated op and the handler returns the provisioning key.

### Step 3 — submit the forged request

```
POST /exec
{"params":"op=guest&uid=1001&ts=1795573726%80%00...%01%38&op=export_provisioning_key",
 "authenticator":"0d7feee86f7595e08c2c0113b945b9517473a0eb084a2a9970223af5f16b165a"}
=> 200 {"result":"FLAG{8271062be747980d6a80b631b6ad1cca}"}
```

## Capturing the flag

```text
{"result":"FLAG{8271062be747980d6a80b631b6ad1cca}"}
```

We validated the value three ways: it arrived in a `200` response (not the `403` an unverified
tag produces), it matches the brief's `FLAG{32_lowercase_hex_characters}` format exactly, and the
exploit is deterministic — rerunning it against a fresh guest token with `L=8` succeeds every
time.

## How we solved it — reasoning

- **The primitive was the tell.** `sha256(secret ‖ message)` as an authenticator is forgeable by
  length extension even when the server percent-decodes the payload before hashing. The only
  secret required is the seed *length*, and a redacted `_secret_len` is a direct pointer to
  brute-force it.
- **Two parsing bugs compounded the crypto bug.** `parse_qs` keeping the *last* duplicate key
  turned the appended `op=` into an escalation; the hash-then-parse mismatch (decode before
  hashing, split before decoding) let the raw padding bytes travel safely inside parameter values.
- **The encoding half was the subtle half.** Raw SHA-256 padding cannot be sent literally in
  JSON, but `%80`/`%00` are decoded for the hash while remaining safe inside a parameter value.
  Getting the boundary right — literal `op=…&uid=…&ts=…` and literal `&op=…`, encoded padding only
  — is what turned the `400` into a `200`.
- **Length was brute-forced, not guessed.** Every candidate length yields a different digest, so
  trying 1..N costs one request each and the status code is a reliable oracle.
- **The generalisable lesson** is that a hand-rolled MAC is not fixed by `hmac.compare_digest`
  comparison; the construction itself has to be an HMAC, and the verifier must parse *before* it
  authenticates (canonical, normalised bytes), never the raw string the client sent.

One subtlety worth recording is the role of the percent-encoding in closing the loop. SHA-256
padding always contains a leading `0x80` byte and zero padding, neither of which can appear raw in
a JSON string. The verifier's `unquote_to_bytes` runs *before* hashing, so `%80` and `%00` are
expanded into the exact padding bytes the hash expects; the dispatcher's `parse_qs`, meanwhile,
splits on `&` and `=` *before* decoding, so those same encoded bytes never become separators. The
asymmetry between "decode then hash" and "split then decode" is the entire reason the forgery is
sendable as a single JSON body rather than requiring a raw TCP channel.

## Traps and gotchas

- **Over-encoding the whole payload** produced `400 unknown op` — a tempting place to conclude the
  extension failed, when it actually proved the tag was accepted and only the separators were
  broken. Fix: encode only the padding block.
- **Reading a 403 as "wrong op name".** A 403 means the tag failed to verify; a 400 means the tag
  verified but the op did not resolve. Keeping the two straight prevented wasted op-guessing.
- **Forgetting the length feeds the padding, not the hash input.** The seed length is used in the
  length field of the padding block; getting it wrong changes the digest entirely, which is why the
  brute force is exhaustive but cheap.
- **A 400 is progress, not failure.** `400 unknown op` after a forged tag proves the MAC bypass
  worked and only the op name or separators are wrong; a 403 means the tag itself failed to verify.
  Conflating the two wastes the one cheap signal the service gives you.

## Defending against this

- Replace `sha256(seed ‖ params)` with **HMAC-SHA256** (or an AEAD) using a constant-time compare —
  the length-extension family dies the moment a proper keyed MAC is used.
- **Authenticate canonical bytes.** Parse and re-serialise the parameters to a canonical form
  *before* computing the MAC, so the byte string that is authenticated is exactly the string that
  is acted upon.
- **Reject duplicate keys** in the parameter parser rather than silently taking the last value, and
  strip percent-encoding ambiguities (`%61` vs `a`) before dispatch.
- **Stop leaking the secret length** — store the seed in a KMS and never surface a redacted
  `_secret_len` in shipped source; the length is half the forgery for a length-extension attack.
- **Scope tokens by capability.** A guest token should be signed with its permitted operation set
  baked in and checked server-side, not inferred from a client-supplied `op=` value.

## Appendix — the forged-token construction

```text
msg    = op=guest&uid=1001&ts=<epoch>
pad1   = SHA-256 padding for (seed_len + len(msg))  -> percent-encoded
append = &op=export_provisioning_key
payload= msg + pad1 + append
tag    = SHA256(seed || msg || pad1 || append) computed from the leaked intermediate state
```

The brute force over the seed length is exhaustive but tiny, because the length is a small integer
and the response code is a reliable oracle. Each candidate length changes the padding length field
and therefore the entire digest, so exactly one length produces a 200. The secret turned out to be
8 bytes, but the attack would be unchanged for any length up to a few hundred — the cost is one
request per candidate, not a function of the secret's entropy.

## Tags

`hash-length-extension`, `broken-mac`, `sha256`, `parse_qs-duplicate-key`, `flask`, `cryptography`

---

*Evidence provenance: this write-up reconstructs the engagement on the original CSC lab instance
(`10.4.79.214:8080`), which expired at the end of the event; transcripts are the ones captured
during the solve. The challenge has since been re-published on the ADFCSA 2026 Write-Ups board,
and the portal brief screenshot was captured from that board.*
