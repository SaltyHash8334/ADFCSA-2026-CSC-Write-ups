# Reinventing wheels for a ship — building a trustable chroot runner to satisfy a hidden checker

| | |
|---|---|
| **Competition** | ADF CSA Cyber Skills Challenge 2026 (CSC) |
| **Mission** | The Grid Under Siege |
| **Category** | API Development (AD) |
| **Difficulty** | Novice · 130 pts |
| **Target** | `10.1.158.90` — web checker `:5000`, SSH relay `:22` |
| **Flag** | `FLAG{re1nv3nt10n_helps_learn1ng}` |

**Print edition:** [`pdf/reinventing-wheels-for-a-ship.pdf`](../pdf/reinventing-wheels-for-a-ship.pdf)


## TL;DR

The task is not to break anything: it is to *build* the disposable runner the taskforce needs. A
service must accept a gzip'd rootfs tarball, extract it fresh for every run, and execute an arbitrary
argv **inside a chroot as root** on **x86-64**, returning stdout in under 15 s. Once the runner is live
and reachable through an SSH reverse forward, the checker at `:5000` pushes its own test image,
exercises the API, and delivers the flag. The two interesting problems were the arm64 host (solved with
the pre-registered `binfmt_misc` qemu-x86_64 handler — its `F` flag survives `chroot`) and two
undocumented checker contracts: the `PUT` reply must **echo the image name as plain text**, and the
front-end can wedge into a self-clearing 500 state.

## The brief

> The Relay keeps shipping its payloads as packaged filesystem images that move along the Freight
> Corridor, and the taskforce keeps needing somewhere disposable to run them. ANCHOR wants an in-house
> runner the team can trust: something far simpler than the container stacks nobody on the floor fully
> understands anymore. Build the simple version. The service takes a gzip'd tarball of a filesystem (in
> .tar.gz format) and runs the command defined inside. Run all commands as root, just like in a docker
> container, and keep every execution fresh so one run can't affect the next. Use chroot to jail the
> mini container to the extracted file system.

**Flag format:** `FLAG{y0ur_f14g_her3}` · **Skills:** chroot, binfmt_misc, qemu-user, multipart upload, API engineering

## What we were looking at

| Item | Detail |
|---|---|
| Target | `10.1.158.90` — web checker on `:5000`, SSH relay on `:22` |
| Service | our own runner, exposed via SSH reverse forward |
| Supplied artefacts | `alpine_base.tar.gz` (x86-64 Alpine 3.18.4 rootfs) + `API_SPEC.md` |
| Credentials | generated per-session via `/cred_gen` (e.g. `idofph4` / `7e16645fb3`) |

The deliverable is a working service, not an exploit — the flag only arrives if the service behaves,
and the checker tests properties, not vulnerabilities. Two of those properties are never written down
in the spec — the x86-64 arch (on an arm64 host) and the plain-text push echo — and both only surfaced
by failing the checker once.

## Attack chain at a glance

```text
 [1] Build the runner        PUT /image/push/{tag} → 201 + TAG AS PLAIN TEXT (not JSON)
      │                     POST /container/run → raw stdout, 200 (non-zero exit = non-2xx)
      │                     GET /flag → 200
      ▼
 [2] Run safely              root ThreadingHTTPServer ; manual multipart parse
      │  defensive tar extraction (skip devices, drop ".."/absolute, recreate symlinks)
      │  unique run dir, removed afterwards
      │  argv via shlex.split + /usr/sbin/chroot ; killpg on timeout
      ▼
 [3] Checker probes          forward a port with ssh -R, GET /check?port=<forwarded>
      │  the supplied image carries /uwu.com, a Cosmopolitan APE filter (stdin → U/u quadruples)
      ▼
 [4] What the hidden tests do cat /etc/os-release ; sh -c /uwu.com</etc/os-release
      └─▶ "Check successful!" → FLAG{re1nv3nt10n_helps_learn1ng}
```

## Reconnaissance

1. Read the front-end and the contract.

```bash
$ curl -s http://10.1.158.90:5000/ | head
<title>Reinventing ship wheels</title>
<a href=/cred_gen>Generate credentials</a>

$ curl -s -c jar -b jar -L http://10.1.158.90:5000/cred_gen
username: idofph4
password: 7e16645fb3
Example SSH reverse port forward command ...:
  ssh ... 10.1.158.90 -R 0:localhost:5000 -N -l idofph4
<form action=/check method=GET>
<p>your forwarded port:<input name=port placeholder=12345></p>
```

**Read:** the API is `PUT /image/push/{tag}` (multipart rootfs → `201`), `POST /container/run`
(`{"image","command","timeout","stdin"}` → `200` + stdout), `GET /flag?f=FLAG{...}` (log it).

2. Find the architecture mismatch — this is where the challenge actually starts.

```bash
$ uname -m
aarch64
$ file alpine_base*/bin/busybox
ELF 64-bit LSB pie executable, x86-64 ... interpreter /lib/ld-musl-x86_64.so.1
$ cat /proc/sys/fs/binfmt_misc/qemu-x86_64
enabled
interpreter /usr/bin/qemu-x86_64
flags: POF                      # F = fix-binary: interpreter held open, survives chroot
magic 7f454c4602010100000000000000000002003e00
```

**Read:** the host is arm64 while the contract demands x86-64; the already-registered `binfmt_misc`
entry with the `F` (fix-binary) flag solves it, because the interpreter fd stays open across `chroot`.

## The investigation

### Hypothesis 1 — attack the checker

Wrong instinct. The brief is a *systems* brief, not an exploitation brief: the flag arrives only if the
service behaves. The first hour went into a correct implementation and a local acceptance suite rather
than attacking `:5000`. That suite was run against `alpine_base.tar.gz` locally before the first remote
check — `uname -m; id -u; echo hello`, a freshness test (`cat /root/state.txt` → ENOENT), a timeout
test (`sleep 30` → 504), a non-zero exit (`false` → 500), and a stdin test (`cat` with piped input).

### Hypothesis 2 — the push reply is free-form

The first `/check` returned `Image name not returned on push` even though our `201` body was
`{"status":"created","image":"custom",...}`. A richer JSON body failed identically, so the check was
not a substring test — it wants the name **verbatim as the body** (a plain-text echo of the URL tag).

### Hypothesis 3 — "my server is broken"

After an aborted check, every `/check` returned an instant `500` with **zero TCP connections** reaching
the tunnel (`grep -c forwarded-tcpip tunnel.log` → 0). A request that never leaves the app cannot be
caused by our service — the app's check path was stuck, and it cleared on its own ~7 minutes later.

## What didn't work

| Attempt | Result | What it ruled out |
|---|---|---|
| Attack the `:5000` front-end | nothing exploitable; flag gated on the checker | it is a build challenge, not a break |
| JSON body on `PUT` reply | `Image name not returned on push` | the checker wants the tag verbatim, plain text |
| Editing the runner during a wedged `/check` | no traffic reached the tunnel | the front-end was stuck, not our server |
| Refuse the arm64/x86-64 mismatch | dead end | use `binfmt_misc` qemu-x86_64 instead |

The pattern: every failure was a *contract* misunderstanding, not a bug in the core runner — the
checker's expectations were recoverable by reading its test image and its error strings literally.

## The breakthrough

Two undocumented checker contracts decide this challenge. First, the `PUT /image/push/{tag}` reply must
**echo the tag as plain text** — any JSON shape fails. Second, unpacking the checker's own pushed image
(`custom.tar.gz`) revealed Alpine 3.16.7 plus a 1 MB static ELF at `/uwu.com` whose `main` reads stdin a
byte at a time and writes four `U`/`u` chars per byte (`-d` reverses it). That told us exactly what the
hidden tests exercise — stdin, pipes, shell redirection, static x86-64 execution — and let us reproduce
them locally before the next attempt. Reading those two contracts — the plain-text echo and the x86-64
requirement — from the checker's own behaviour rather than from the spec is what turned a failing
submission into the flag.

## Exploitation (building the runner)

### 1. Server (`server.py`, Python 3 stdlib, run as root)

- `ThreadingHTTPServer` on `0.0.0.0:8000`; a systemd unit runs it as root so `chroot(2)` is permitted.
- Manual multipart parser (Python 3.14 removed `cgi`), part name `file`, tag validated against
  `^[A-Za-z0-9][A-Za-z0-9_.-]*$`.
- `POST /container/run`: `shlex.split(command)` → `Popen(["/usr/sbin/chroot", root] + argv)` — GNU
  chroot execs the program itself, so **no host shell** is involved; `timeout` clamped to 15 s;
  `start_new_session=True` + `os.killpg(SIGKILL)` on expiry; `200` + stdout, `500` + JSON on non-zero
  rc, `504` on timeout.
- `GET /flag?f=...` appends to `/var/tmp/rwrunner/flags.log` and returns `200`.

Defensive extraction: each member name is normalised, absolute paths and `..` are dropped, device nodes
and FIFOs are skipped, symlinks are recreated verbatim (absolute targets resolve *inside* the chroot).
Every run extracts into `runs/<uuid>/` and `rmtree`s it afterwards; `/dev/{null,zero,full,random,
urandom,tty}` are `mknod`ed and `/tmp` is `1777`.

### 2. Local acceptance tests

```bash
$ curl -X PUT -F file=@alpine_base.tar.gz http://127.0.0.1:8000/image/push/alpine
{"status": "created", ...}                      HTTP 201
$ curl -X POST -d '{"image":"alpine","command":"/bin/sh -c \"uname -m; id -u; echo hello\""}' ...
x86_64
0
hello                                           HTTP 200
$ ... {"command":"sh -c \"echo persisted > /root/state.txt\""}   # 200 "wrote"
$ ... {"command":"cat /root/state.txt"}                           # 500 ENOENT  (fresh each run)
$ ... {"command":"sleep 30"}                                      # 504 after 15.07 s
$ ... {"command":"cat","stdin":"piped-input"}                     # 200 "piped-input"
```

`uname -m` prints `x86_64` even on the arm64 host because qemu-user emulates the `uname` syscall for
the guest — the kernel never answers.

### 3. Expose it

The lab account is `nologin`, but port forwarding does not need a shell:

```bash
$ sshpass -p <pw> ssh -v -N -R 0:localhost:8000 -l <user> 10.1.158.90
Allocated port 38387 for remote forward to localhost:8000
$ curl "http://10.1.158.90:5000/check?port=38387"
Check successful! See your server logs for the flag.
```

## Capturing the flag

```text
2026-11-25T14:06:07 FLAG RECEIVED: FLAG{re1nv3nt10n_helps_learn1ng}
2026-11-25T14:06:07 "GET /flag?f=FLAG%7Bre1nv3nt10n_helps_learn1ng%7D HTTP/1.1" 200
```

The flag arrived in our own `/flag` handler log — twice, because the checker ran twice (once with
browser-style headers, once without). Format matches `FLAG{y0ur_f14g_her3}`, and the URL-decoded value
(`FLAG%7Bre1nv3nt10n_helps_learn1ng%7D`) equals the logged plaintext.

## How we solved it — reasoning

- **Read the deliverable literally.** "run as root, fresh each run, x86-64, chroot, 15 s" is a systems
  brief; the flag arrives only if the service behaves.
- **Spot the architecture mismatch early.** `aarch64` host, x86-64 musl rootfs. Reading
  `/proc/sys/fs/binfmt_misc/qemu-x86_64` showed `flags: POF` — `F` (fix-binary) keeps the interpreter
  open across `chroot`; `sudo chroot <rootfs> /bin/busybox echo ok` confirmed it.
- **The push reply is part of the protocol.** The checker wants the tag verbatim as the body, plus
  `Location`/`X-Image-Name` headers as a belt-and-braces hedge.
- **Read the checker's own test image instead of guessing.** `/uwu.com` is a static x86-64 ELF that
  encodes stdin byte-by-byte; reproducing it locally (`./uwu.com` on `AAAA` → `UuuUUuuUUuuUUuuU`)
  told us exactly what the hidden tests exercise.
- **Distinguish "my server is broken" from "the front-end is wedged".** A `/check` that 500s with zero
  traffic in the tunnel logs cannot be our service; wait/re-issue rather than editing a working runner.
  The browser-style headers we added at the moment it recovered were *not* the gate — the next call
  without them also succeeded.
- **Confirm from the wire, not the UI.** The checker's requests showed `Host: sshd:38387` (it reaches
  the SSH container by Docker DNS through our forwarded port), tag `custom`, and the exact commands
  `cat /etc/os-release` and `sh -c /uwu.com</etc/os-release`.
- **The browser-style headers were not the gate.** We added `Referer`/`User-Agent` at the exact moment
  the front-end recovered from its wedged state, but the very next `/check` without those headers also
  succeeded — the recovery was the front-end clearing its own stuck state, not our headers.

## Traps and gotchas

- **The `PUT` reply must be plain text** — any JSON body fails with `Image name not returned on push`.
- **A wedged `/check` 500s before touching your service** — prove it by diffing the app's response
  against your tunnel logs before changing code.
- **On arm64 the default `objdump` cannot decode the x86-64 test binary** — use
  `x86_64-linux-gnu-objdump` (it reports "architecture UNKNOWN").
- **Python 3.14 removed `cgi`** — the multipart parser must be hand-written.
- **The lab account is `nologin`** — port forwarding still works; you just never get a shell.
- **`uname -m` inside the guest lies** — qemu-user emulates the `uname` syscall, so the chrooted
  x86-64 binary reports `x86_64` even on the arm64 host; the host's true arch only shows from outside
  the chroot.

## Defending against this

- **Extract into a fresh directory per run and `rmtree` it afterwards** — freshness is the whole point;
  state must not survive between runs.
- **Validate and normalise every tar member** — drop absolute paths and `..`, skip device nodes/FIFOs,
  and resolve symlinks inside the chroot.
- **Exec the command directly (`chroot root argv`), never through a host shell** — `shlex.split` plus
  `Popen(list)` avoids shell interpolation entirely.
- **Clamp the timeout and kill the whole process group** — `start_new_session` + `killpg(SIGKILL)` means
  a runaway guest cannot outlive its 15 s budget.
- **Run the listener as a dedicated unprivileged user**, dropping to root only for the `chroot` call, so
  the exposed HTTP surface cannot itself reach the host.
- **Listen on loopback by default.** The runner is only ever reached through the SSH reverse forward;
  binding `0.0.0.0` exposes a root `chroot` primitive to anything that can reach the box.

## Appendix — API

| route | behaviour |
|---|---|
| `PUT /image/push/{tag}` | multipart rootfs `.tar.gz` → `201` + plain-text tag echo |
| `POST /container/run` | `{"image","command","timeout","stdin"}` → `200` + stdout |
| `GET /flag?f=FLAG{...}` | log + `200` |

## Tags

`containers`, `chroot`, `binfmt_misc`, `qemu-user`, `x86_64-on-arm64`, `api-build`, `multipart`, `tar-extraction`, `ssh-reverse-tunnel`

---

*Evidence provenance: this write-up reconstructs the engagement on the original CSC lab instance
(`10.1.158.90`), which expired at the end of the event; transcripts are the ones captured during the
solve. The challenge has since been re-published on the ADFCSA 2026 Write-Ups board.*
