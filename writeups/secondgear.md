# secondGear — Host-header virtual-host confusion

| | |
|---|---|
| **Competition** | ADF CSA Cyber Skills Challenge 2026 (CSC) |
| **Mission** | Trust Exploited |
| **Category** | Network Exploitation (NX) |
| **Difficulty** | Proficient · 210 pts |
| **Target** | `10.5.38.86:8080` — nginx 1.15.12 fronting Werkzeug/3.0.3 (Python 3.11.17) |
| **Flag** | `FLAG{SMUGGLING_Sm0947fh48D}` |

**Print edition:** [`pdf/secondgear.pdf`](../pdf/secondgear.pdf)


## TL;DR

A guest-facing dashboard runs behind nginx and advertises an `internal-auth` feature while refusing
`/admin` and `/login` to outsiders. The "internal" company it answers to is a second nginx virtual
host, `internal-api.local`, served on the **same port**. The front vhost's access guard does not
cover that vhost: selecting it with a `Host` header exposes the internal API's login, which leaks
the admin HTTP Basic credential (`admin:admin`) in its own response headers. Replaying that
credential against `/admin` on the internal vhost returns the flag — a textbook Host-header /
virtual-host confusion, with the "smuggled" credential as the payoff.

## The brief

> A company exposed its dashboard for guests — the kind of convenience that looks harmless until you
> notice who the company actually answers to. It sits inside the Relay, the string of front firms and
> captured servers The Broadcaster operates through, and the guest view is the only part they ever
> meant an outsider to see. The taskforce would like the rest. Everything looks normal... until it
> doesn't. Explore. Observe. Escalate. Your goal? Escalate privilege and see what's behind the
> dashboard.

**Flag format:** `FLAG{F1aG_G0R8t}` · **Skills:** Network Exploitation (NX)

## What we were looking at

| Item | Detail |
|---|---|
| Target | `http://10.5.38.86:8080` |
| Service | Flask/Werkzeug dashboard behind nginx 1.15.12 |
| Supplied artefacts | none — black-box |
| Credentials | none supplied; `admin:admin` recovered during the solve |

The story frames this as a front company's guest dashboard that was only ever meant to show the
public surface, with the interesting parts kept "internal". We were dropped in with nothing but the
address, so the whole challenge was observation and correlation before any exploitation. The word
"smuggling" in the flag itself turned out to describe the actual mechanism — a credential carried
out of the "internal" network in a response header — but we only understood that after the fact.

## Attack chain at a glance

```text
 [1] GET /admin  →  403             nginx vhost "external"; /login also 403
      │  tripping the limiter returns 429 with  X-Backend: internal-api.local
      ▼
 [2] Host: internal-api.local       a SECOND vhost on the same listener; /login now answers
      │  POST /login username=admin&password=admin → 200
      ▼
 [3] Response is an inversion    Set-Cookie + X-Session-Token
      │  + Authorization: Basic <admin:admin> — validated, then echoed back
      ▼
 [4] Replay the Basic header        GET /admin with Host: internal-api.local + -u admin:admin
      └─▶ FLAG{SMUGGLING_Sm0947fh48D}
```

## Reconnaissance

1. Port scan.

```bash
$ nmap -p- 10.5.38.86
8080/tcp open  nginx/1.15.12
```

**Read:** one service only; everything hangs off a single nginx listener, so any "internal" service
must be sharing that port rather than living behind another open one.

2. Map the guest surface. The backend fingerprint came from Werkzeug's uppercase status lines and
Flask 404/405 pages — Werkzeug/3.0.3 on Python 3.11.17. The routes broke down as: `/`, `/metrics`,
`/downloads`, `/config`, `/logs`, `/api/config` all return 200, while `/admin` and `/login` return
`403 Forbidden` with a 9-byte body. The split was the first signal: a dashboard that exposes its
logs, config and metrics to guests, but walls off exactly two routes, is showing us where the
boundary is.

3. Pull the two leaks that mattered. `/config` lists the feature set, and `/logs` spills an internal
address.

```text
$ curl -s http://10.5.38.86:8080/config
Environment: staging · Version: 2.1.3 · Features: logging, rate-limit, internal-auth · Proxy Enabled: True

$ curl -s http://10.5.38.86:8080/logs
metrics page accessed by 172.18.0.2
```

**Read:** there is an `internal-auth` boundary to break, a proxy in the path, and an internal host
(`172.18.0.2`, the Docker bridge) that the logs name. Together these suggested the dashboard is a
front for a named internal service.

4. Trigger the rate limiter and read the response headers.

```text
HTTP/1.1 429 TOO MANY REQUESTS
X-Backend: internal-api.local
```

**Read:** this header is the first hard naming of the hidden virtual host, and it arrived on an error
page — the kind of detail that only shows up when you push the service into a non-happy path.

## The investigation

### Hypothesis 1 — the "internal" boundary is an IP check on request headers

The obvious first move was to spoof `X-Forwarded-For` and `X-Real-IP` as `127.0.0.1`, `172.18.0.2`,
`10.5.38.86`, the VPN address, and the Docker gateway, and replay them at `/admin`. The reasoning
was that a dashboard which logs "accessed by 172.18.0.2" and advertises `internal-auth` probably
trusts some notion of "from the inside". Every single request still came back 403. That failure was
itself the clue: nginx **overwrites** those headers, so the boundary could not possibly be an IP
check on request headers. We had the service *name*, `internal-api.local`, from the 429 header, and
a service name on nginx is normally selected by the `Host` header — which the client controls.

### Hypothesis 2 — the guard is attached to a vhost, not to the port

The turning point was realising `internal-auth` is enforced on the default vhost only. Probing
`Host: internal-api.local` on the front's guarded `/login` returned **200 with a login form**
instead of 403 — the internal vhost was answering on the same port. That reframed everything: the
"internal" boundary is nothing more than a Host header, and we had just been handed the name to set
it to.

### Hypothesis 3 — the login endpoint will hand back something usable

With the internal vhost reachable, the next question was whether it was independently protected.
The `/config` feature list had told us `internal-auth` exists, but nothing guaranteed it applied on
the internal vhost. We submitted a guess of `admin:admin` — the single most common seeded pair —
not expecting it to work, but wanting to see *how* the endpoint behaved. It returned `200` with a
`Welcome admin` page, and more importantly, a stack of headers we had not sent: `Authorization:
Basic`, a `Set-Cookie`, and an `X-Session-Token`. The login had validated the credential and then
echoed it back. That is the exact inversion of what an "internal" boundary should do, and it meant
we no longer needed to guess anything at all — the server had just told us the credential.

## What didn't work

| Attempt | Result | What it ruled out |
|---|---|---|
| Spoofing `X-Forwarded-For` / `X-Real-IP` as `127.0.0.1`, `172.18.0.2`, the VPN address, the Docker gateway | 403 on every `/admin` request | the boundary is not an IP allow-list on request headers; nginx overwrites them |
| Brute-forcing `/admin` on the default vhost | persistent 403, 9-byte body | the guard is vhost-scoped, not a shared route check |
| Wrong-password login on the internal vhost | 200 but no `Authorization` header returned | the credential is validated server-side; `admin:admin` is the actual pair |

The pattern behind these: we kept attacking the *front* service as if its guard were the whole
system. Once we treated the leaked `X-Backend` name as a vhost selector and re-tested every guarded
route under `Host: internal-api.local`, the boundary fell over almost immediately — which is the
symptom that the "internal" label was never a network boundary at all.

## The breakthrough

`internal-auth` was enforced on the default vhost only. nginx happily routed
`Host: internal-api.local` on the same port to the internal API, whose `/login` returned the admin
HTTP Basic credential in its own response headers — `Authorization: Basic` (base64 of
`admin:admin`), a session cookie, and an `X-Session-Token` — and whose `/admin` then accepted that
credential. The "smuggling" in the challenge name is the credential crossing back out to the
outsider: the login endpoint that was supposed to keep secrets in echoes them straight out. The chain has three independent failures — vhost-scoped auth, a
credential-echoing login, and a Basic-protected admin route — any one of which alone would have
stalled us, but which together collapse to a single curl.

## Exploitation

Step 1 — reach the hidden vhost's login and capture the leaked credential.

```bash
curl -s -D login.h -H "Host: internal-api.local" \
     -X POST -d "username=admin&password=admin" \
     http://10.5.38.86:8080/login

# 200 OK
# Authorization: Basic <YWRta...W4=>        <- base64 of admin:admin
# Set-Cookie: ***
# X-Session-Token: 36e5…                     <- per-login token
```

Step 2 — replay the leaked Basic credential against `/admin` on the same vhost.

```bash
AUTH=$(grep -i '^Authorization:' login.h | cut -d' ' -f2- | tr -d '\r')
curl -s -H "Host: internal-api.local" -H "Authorization: $AUTH" \
     http://10.5.38.86:8080/admin

# FLAG{SMUGGLING_Sm0947fh48D}
```

The whole chain collapses to one line once the credential is known:

```bash
curl -H "Host: internal-api.local" -u admin:admin http://10.5.38.86:8080/admin
# FLAG{SMUGGLING_Sm0947fh48D}
```

We verified the result with `admin_status=200 size=27`, and confirmed the credential is validated
by the fact that a wrong-password login returns no `Authorization` header at all — the server only
echoes the credential when it matches.

## Capturing the flag

```text
FLAG{SMUGGLING_Sm0947fh48D}
```

The 27-byte body matched the brief's `FLAG{F1aG_G0R8t}` shape and was returned only after the
recovered Basic credential was replayed against the internal vhost — so the flag was tied to the
exact escalation path, not to any single guess.

## How we solved it — reasoning

1. **Observe before escalating.** The brief said "everything looks normal… until it doesn't", so the
   first hours were pure observation. Two artefacts correlated: `/logs` showed `172.18.0.2`, and the
   429 page carried `X-Backend: internal-api.local`. `/config` independently confirmed a proxy and an
   `internal-auth` feature.
2. **The failed IP-spoofing was the decisive negative result.** Because nginx overwrites the
   forwarding headers, the 403s told us the boundary could not be header-IP-based — so the only
   remaining candidate for "internal" on a single-port nginx was the `Host` header.
3. **Re-test the guarded routes on the new vhost.** The moment `Host: internal-api.local` returned a
   login form where the front 403'd, the model was confirmed, and the credential leak was a direct
   consequence of the internal login echoing the Basic credential it had just validated.

The general lesson: access control bound to `server_name` is not bound to the listener. The moment a
hidden vhost is named anywhere — even in an error header — try selecting it with `Host` and re-run
every guarded route against it. It costs one request and frequently collapses the whole "internal"
story. The secondary lesson is about reading *non-happy* responses: the `X-Backend` header that
cracked the case only appeared on a 429, so the habit of intentionally tripping rate limiters and
error paths, not just browsing the 200 surface, was the difference between solving it and staring at
a 403 forever.

## Traps and gotchas

- **Don't waste time on IP spoofing** — nginx overwrites `X-Forwarded-For`/`X-Real-IP`, so those
  probes all 403 and can mislead you into thinking the guard is path-based.
- **The hidden name only appears on the 429** — you have to actually trip the rate limiter to read
  `X-Backend: internal-api.local`; a polite crawl never sees it.
- **Wrong-password login still returns 200** — the discriminator is the presence of the
  `Authorization` response header, not the status code.
- **The `Host` header must be set on *every* request** to the internal routes; omitting it silently
  drops you back onto the default vhost's 403.

## Defending against this

- Bind the internal API to a separate listener (or an internal-only socket), not a second
  `server_name` on the public port.
- Never reflect a validated credential (`Authorization` header, session token) back in a login
  response — the login should set a session, not echo the secret.
- Add a default-server catch-all in nginx that drops unknown `Host` values, so a client-chosen
  `Host` can't reach an unintended vhost.
- Move `internal-auth` into the application itself (authenticate every route), rather than a
  vhost-level gate that only covers one of several vhosts.

## Appendix — full request sequence

```bash
# enumerate + leak the vhost name
curl -s http://10.5.38.86:8080/config
curl -s http://10.5.38.86:8080/logs
curl -s -D - -H "Host: internal-api.local" http://10.5.38.86:8080/login   # 200 vs 403

# credential leak + flag
curl -s -D login.h -H "Host: internal-api.local" -X POST \
     -d "username=admin&password=admin" http://10.5.38.86:8080/login
AUTH=$(grep -i '^Authorization:' login.h | cut -d' ' -f2- | tr -d '\r')
curl -s -H "Host: internal-api.local" -H "Authorization: $AUTH" http://10.5.38.86:8080/admin
```

## Tags

`nginx`, `virtual-host`, `host-header`, `vhost-confusion`, `internal-auth`, `basic-auth`, `credential-leak`, `flask`, `werkzeug`, `http-429`

---

*Evidence provenance: this write-up reconstructs the engagement on the original CSC lab instance
(10.5.38.86), which expired at the end of the event; transcripts are the ones captured during the
solve. The challenge has since been re-published on the ADFCSA 2026 Write-Ups board.*
