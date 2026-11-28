# OpenPorts — Whiskerbrook Rewards — a role held in a plain, unsigned cookie

| | |
|---|---|
| **Competition** | ADF CSA Cyber Skills Challenge 2026 (CSC) |
| **Mission** | Off-board task (original CSC delivery) |
| **Category** | Web Exploitation (WX) |
| **Difficulty** | Novice · 1 flag (off-board task) |
| **Target** | `10.0.233.75:5000` — Werkzeug/3.1.8 Python/3.11.16 (Flask member portal) |
| **Flag** | `FLAG{WB-VAULT-KEY-7734-HOUSEBLEND}` |

**Print edition:** [`pdf/openports-whiskerbrook.pdf`](../pdf/openports-whiskerbrook.pdf)

## TL;DR

Whiskerbrook Rewards is a Flask member portal for a fictional cat-food loyalty programme. The guest
credentials are printed on the front page, and logging in sets a **plain, unsigned `role=member`
cookie**. The server performs no session validation at all: anyone can send `Cookie: role=staff`
without ever logging in and reach the internal staff dashboard and its `/staff/manifest` endpoint,
which returns the vault key. The flag is `FLAG{WB-VAULT-KEY-7734-HOUSEBLEND}`.

## The brief

This task is no longer listed on the ADFCSA 2026 Write-Ups board; it is documented here from the
original event delivery. The challenge was a Web Exploitation exercise: a Flask member portal for a
fictional cat-food loyalty programme ("Whiskerbrook Rewards") exposed on TCP 5000. The objective
was to bypass the portal's authorisation and retrieve the staff vault key, submitted in the
portal's `FLAG{vault-key-example}` format.

**Flag format:** `FLAG{vault-key-example}` · **Skills:** cookie tampering, broken access control, privilege escalation

## What we were looking at

| Item | Detail |
|---|---|
| Target | `10.0.233.75:5000` (Flask/Werkzeug) |
| Service | Whiskerbrook Rewards member portal — `/`, `/login`, `/staff`, `/staff/manifest` |
| Supplied artefacts | The issued lab IP (stale) and the portal itself |
| Credentials | `guest` / `guest123` — printed on the front page |

The challenge was a self-documenting Flask app: the landing page handed out the guest credentials
and leaked the staff path in an HTML comment. The whole vulnerability was in the session model —
the login issued a plain, unsigned `role` cookie and the server trusted whatever value the client
sent. The original engagement notes masked the literal cookie header, but the mechanism is
unambiguous: a `role` cookie whose value the server compares against the string `staff`. A full TCP
scan of the host showed only `5000/tcp` open, so there was nothing else to chase.

The exploit is a textbook demonstration of why authorisation state must never live in a
client-editable value. The server had every chance to anchor the decision server-side — a signed
session, a database lookup, an HMAC on the cookie — and instead compared a bare string the client
supplied. The consequence is that "privilege escalation" here was not a memory corruption or a
token forgery but a one-character edit, which is the whole reason the challenge is rated Easy.

## Reconnaissance

1. Reconcile "target down" before doubting the target.

The supplied IP (`10.0.233.7:5000`) was filtered, but the WireGuard tunnel was healthy (handshake
seconds old, 81 MB received), so the host was not unreachable — the instance had moved. A `/24`
sweep on the one port named in the brief found the live lab:

```text
nmap -Pn -n -p5000 --open --min-rate 500 --max-retries 1 10.0.233.0/24
# => 10.0.233.75:5000 open  (Werkzeug/3.1.8 Python/3.11.16)
```

**Read:** the live instance had migrated to a new address in the same segment.

2. Read the landing page.

```bash
curl -s http://10.0.233.75:5000/
```

The home page prints `guest` / `guest123` and leaks the staff path in an HTML comment:

```html
<!-- Staff area: /staff -->
```

**Read:** the page converts the task from "find hidden endpoints" to "satisfy the staff check".

3. Probe the privileged path.

`/staff` returned `403 Forbidden` when unauthenticated or with `role=member`.

**Read:** there is a gate, and it is a role check on the client-supplied cookie.

## The investigation

### Hypothesis 1 — the role is enforced server-side (rejected)

Login sets `Set-Cookie: role=member`. The cookie is neither signed nor tied to a server-side
session, so it cannot be server-enforced — a bare, human-readable role with no signature. A
`__Host-`/HMAC-prefixed session or a JWT would have forced a forgery step; a plain string means the
check is client-side.

### Hypothesis 2 — some role value grants staff access

The `/staff` guard compares the cookie to the literal string `staff`. So the question was what value
to send, not how to forge it. Negative controls settled the predicate precisely:
`role=member` → `403`, and `role=admin` / `role=owner` / `role=manager` → `403` — only the literal
`staff` is accepted.

### Hypothesis 3 — the cookie alone is the entire authorisation decision

Repeating the request from a fresh session with only `Cookie: role=staff` (no login at all)
returned the manifest, proving there is no session to break and no signature to forge — the cookie
value is the whole gate.

### Hypothesis 4 — the cookie is the entire session

A Flask app with no server-side session store and no signed cookie has only one place authorisation
can live: the cookie value itself. The clean-session test confirmed it — a request with only
`Cookie: role=staff` and no login returned the manifest. That is stronger than "the check is
client-side": it proves there is no other state to satisfy. If the app had compared against a
database or a signed token, the cookie-only request would have failed regardless of its value.

### Hypothesis 5 — the migration is the first clue about the lab

The issued IP being filtered while the tunnel was healthy told us the instance had moved, not died.
That is a recurring property of these labs: per-competition instances are re-deployed and their
addresses drift within the assigned segment. Sweeping the `/24` on the one port the brief names
(`5000`) is the reliable recovery move, and it found the live portal at `10.0.233.75` on the first
pass.

## What didn't work

| Attempt | Result | What it ruled out |
|---|---|---|
| Use the issued IP `10.0.233.7` | Filtered | The instance had moved; not a dead target |
| Guess the staff endpoint | Not needed — leaked in a comment | The page self-documents `/staff` |
| Try `role=admin` / `role=owner` / `role=manager` | All `403` | An exact string comparison to `staff`, not an enumeration |
| Access `/staff/manifest` without the cookie | `403` | The cookie is the entire gate |

The pattern: the failures were all about scope (a stale IP) and precision (which role literal the
guard expects). What finally made it work was letting the 403s define the predicate — one
character-level change (`member` → `staff`), not an enumeration.

## The breakthrough

The decisive observation was that **a role stored in a plain client cookie is an invitation, not an
access control**. Logging in once reveals the cookie's shape (`role=member`); changing the value and
re-requesting the privileged path directly returned `200` — from a fresh session with no login. The
server had no session to break and no signature to forge, because the client-supplied cookie value
was the entire authorisation decision.

## Exploitation

```bash
# 1. guest login (anything that sets the cookie works)
curl -s -i -X POST -d 'username=guest&password=guest123' \
     http://10.0.233.75:5000/login

# 2. tamper the role cookie to the literal the guard expects
curl -s -o /dev/null -w '%{http_code}\n' \
     -H 'Cookie: role=staff' http://10.0.233.75:5000/staff
# => 200 (staff dashboard)

# 3. pull the vault manifest — no login, clean cookie jar
curl -s -H 'Cookie: role=staff' http://10.0.233.75:5000/staff/manifest
```

Response:

```text
WB-VAULT-KEY-7734-HOUSEBLEND
```

Wrapped in the challenge's `FLAG{...}` format:

```text
FLAG{WB-VAULT-KEY-7734-HOUSEBLEND}
```

## Capturing the flag

```text
FLAG{WB-VAULT-KEY-7734-HOUSEBLEND}
```

We validated it by proving the cookie alone is the gate — the manifest returned the same vault key
from a clean session with only `Cookie: role=staff`, no login. The value matches the portal's
`FLAG{vault-key-example}` format, and no other service is exposed on the host (only `5000/tcp`).

## How we solved it — reasoning

- **Reconcile "target down" before doubting the target.** A filtered IP with a healthy tunnel means
  the instance moved, not that it died — sweep the segment for the live host.
- **Read the page before attacking it.** Guest credentials plus `<!-- Staff area: /staff -->`
  convert the task from endpoint discovery to satisfying a check.
- **Inspect what login actually issues.** A plain `role=member` cookie means the check is
  client-side; a signed session would have forced a forgery step.
- **Let the 403s define the predicate.** `member`, `admin`, `owner`, `manager` all 403; only `staff`
  returns 200 — an exact string comparison, so the fix is one character-level change.
- **Prove it without credentials.** A cookie-only request returning the manifest demonstrates the
  cookie is the entire authorisation decision.

The lesson generalises beyond Flask. Any time a role or a permission travels inside a value the
client can freely edit — a cookie, a hidden form field, a JWT with `alg: none` — the server has
outsourced its access control to the attacker. The reliable test is the one we ran: prove the
privileged path with the credential *alone*, from a clean context. If that succeeds, the server has
no server-side anchor for the decision, and the fix is to introduce one (a signed session), not to
harden the client-side value.

## Traps and gotchas

- **A stale issued IP looks like a down target.** Check tunnel health before concluding the host is
  gone; sweep the segment for the migrated instance.
- **The role literal is exact and case-sensitive.** `admin`/`owner`/`manager` all fail, and so do
  `Staff`, `STAFF` and `staffs` — only `staff` is accepted, so read the comparison rather than
  enumerating a role hierarchy.
- **The cookie is not signed.** Don't waste time on forgery when the value is the whole gate; the
  one-character change (`member` → `staff`) is the entire exploit.
- **A `200` from a cookie-only request is the proof, not a fluke.** If the privileged path answers
  with just a header and no login, stop hunting for a session to break — there isn't one.

## Defending against this

- **Sign and verify session state server-side** (e.g. a signed `HttpOnly` session cookie tied to a
  server-side session store), never a plain client role value.
- **Enforce authorisation in the handler**, not by comparing a client-supplied string — derive the
  role from the authenticated session on the server.
- **Do not leak the admin surface in HTML comments** or on the landing page; the
  `<!-- Staff area: /staff -->` comment is a free map for an attacker.
- **Set `HttpOnly`/`Secure`/`SameSite`** on any cookie that does carry state, so it cannot be read
  or replayed trivially.
- **Treat the guest credentials printed on the page as a design smell.** Publishing `guest` /
  `guest123` on the landing page is an invitation to enumerate the very surface the staff gate
  protects.

## Appendix — key commands

```bash
nmap -Pn -n -p5000 --open --min-rate 500 --max-retries 1 10.0.233.0/24
curl -s -i -X POST -d 'username=guest&password=guest123' http://10.0.233.75:5000/login
curl -s -H 'Cookie: role=staff' http://10.0.233.75:5000/staff/manifest
```

The negative controls were the most informative part of the exercise. `role=member`, `role=admin`,
`role=owner` and `role=manager` all returned 403; only `role=staff` returned 200. That is an exact
string comparison, which means the correction was a single character-level change rather than an
enumeration of a role hierarchy. The full TCP scan of the host showed only `5000/tcp` open, so
there was no secondary service or management port to pivot through — the cookie was the whole
attack surface.

## Tags

`flask`, `cookie-tampering`, `broken-access-control`, `privilege-escalation`, `fifthdomain`, `adfcsa`, `csc-2026`

---

*Evidence provenance: this write-up reconstructs the engagement on the original CSC lab instance
(`10.0.233.75:5000`), which expired at the end of the event; transcripts are the ones captured
during the solve. The task is no longer listed on the ADFCSA 2026 Write-Ups board and is documented
here from the original event delivery.*
