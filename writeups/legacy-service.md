# Legacy Service — a fixed-width command-record overflow past a naive dataset ACL

| | |
|---|---|
| **Competition** | ADF CSA Cyber Skills Challenge 2026 (CSC) |
| **Mission** | The Final Broadcast |
| **Category** | Database Exploitation (DX) |
| **Difficulty** | Expert · 340 pts |
| **Target** | `10.7.100.23:5000` — Flask/Werkzeug 2.0.1, Python 3.9.22 |
| **Flag** | `FLAG{M41nfr4m3_Br34ch_1n_Pr0gr3ss}` |

**Print edition:** [`pdf/legacy-service.pdf`](../pdf/legacy-service.pdf)


## TL;DR

The "public government records site" is a Flask front end over a mock 1970s-style mainframe query engine. The search form is parameterised at the SQL layer, but the value is spliced into a *fixed-width mainframe command record* — feeding a long enough value overflows the record and the tail runs as a second command. That turns the public search box into an unauthenticated mainframe console (`HELP`, `LIST`, `QUERY`, `DEBUG CHECK USER`). The audit log shows `SYSADMIN` reading `RESTRICTED_RECORDS`, while a direct query is `ACCESS DENIED` for `GUEST`; quoting the table name slips past the naive ACL string-compare and returns the dataset, split across three records that reassemble into the flag.

## The brief

> A public government records site — the one citizens use to look up records on an old mainframe system — has started logging access nobody authorised, as if a door was quietly cut into it. With the last broadcast only hours away, the taskforce is watching every system The Broadcaster might ride on its way out, and this one has its attention. ANCHOR, your handler, wants that door mapped before The Broadcaster uses it on-air.
>
> It is a legitimate government service, now bent to The Broadcaster's Relay. Investigate the site and figure out how people are getting access.

**Flag format:** `FLAG{TH7s_1s_H0w_F7a8_L00Ks}` · **Skills:** Database Exploitation

## What we were looking at

| Item | Detail |
|---|---|
| Target | `http://10.7.100.23:5000` — Flask/Werkzeug 2.0.1, Python 3.9.22 |
| Service | Flask front end over a legacy "mainframe" query engine |
| Supplied artefacts | none — network reach to the site only |
| Credentials | valid users `guest` and `sysadmin` (no working password recovered) |

The site is a thin web wrapper over an emulated legacy query engine that consumes fixed-width command records. The "door cut into it" is an internal debug command with no rate limit — the thing the brief asks us to map before it gets used on-air.

## Mission map

| Tier | Stage | Trust boundary | What it gave us |
|---|---|---|---|
| Front | Flask/Werkzeug (`/search`, `/api/login`, `/api/command`) | public 5000 | parameterised SQL; a timing username oracle; a session token gate |
| Engine | legacy query parser (fixed-width records) | reached by overflowing the search value | `HELP`/`LIST`/`QUERY`/`DEBUG CHECK USER` as a console |
| Log | `ACCESS_LOG` dataset | read via `QUERY` | entry 11: `SYSADMIN … QUERY RESTRICTED_RECORDS … SUCCESS` |
| Data | `RESTRICTED_RECORDS` dataset | ACL string-compare on the raw token | quoted table name bypass → three flag fragments |

## Flag ledger

| Flag | Slot | Host / path |
|---|---|---|
| `FLAG{M41nfr4m3_Br34ch_1n_Pr0gr3ss}` | (assembled) | `RESTRICTED_RECORDS`, three `TOP_SECRET` records concatenated in order |

## Attack chain at a glance

```text
 [1] Front  Flask/Werkzeug :5000        /search, /api/login, /api/command
      │  parameterised SQL (no injection) ; login sleeps 10–20 s ; session-token gate
      │  the search value is spliced into a FIXED-WIDTH legacy command record
      ▼
 [2] Engine  legacy query parser        ~48 chars of "%" overruns into a second command
      │  "%"*48 + "HELP" executes HELP → its reply renders as extra search rows
      │  HELP / LIST enumerate commands and datasets
      ▼
 [3] Log  ACCESS_LOG dataset            QUERY ACCESS_LOG LOG_ID 11
      │  "SYSADMIN … QUERY RESTRICTED_RECORDS … SUCCESS"
      ▼
 [4] Data  RESTRICTED_RECORDS           ACL compares the raw token, not the resolved object
      └─▶ QUERY 'RESTRICTED_RECORDS'  →  three fragments, concatenated in ID order
          FLAG{M41nfr4m3_Br34ch_1n_Pr0gr3ss}
```

## Reconnaissance

```bash
nmap -p- <target>                    # only 5000/tcp open; Server: Werkzeug/2.0.1 Python/3.9.22
```

- Routes: `/`, `/search` (GET form, POST results), `/about`, `/admin`, `/api/login`, `/api/command`. No static dir, no debug console, no vhosts.
- `/search` is genuinely parameterised: `'`, `"`, `UNION SELECT`, `OR 1=1` all return "No records found", never a SQL error.
- `/api/login` leaks Python type errors (`data.get('password') + ""`) and has a timing split: valid user + wrong password ≈ 10 s, unknown user ≈ 20 s, and `password:null` returns instantly (500) **only for a valid user** — a fast username oracle. Valid users: `guest`, `sysadmin`.
- `/api/command` needs an in-memory session token from a successful login.

**Read:** ~85k wordlist attempts over the web login found nothing — the front door is not the intended path, and the parameterised `/search` means the injection lives somewhere other than the SQL layer.

## The investigation

The first pass followed the obvious lead — the admin console and `/api/login` — and died there: the login is parameterised, the only valid users are `guest`/`sysadmin`, and the 10 s/20 s sleeps make brute force hopeless (~85k attempts produced nothing). The breakthrough came from treating the search endpoint as a **legacy interface**, not as SQL. Two observations pointed at that: the mock returns `ERROR: NO SUCH TABLE` / `UNRECOGNIZED TOKEN` — a hand-written SQL-ish parser, so behaviour is governed by *its* quirks rather than any RDBMS's; and `/about` talks about a backend "migration" and "temporary delays", while the form warns about an 80-character maximum — the vocabulary of fixed-width records.

Probing the input with runs of `%` (the app doubles `%`, so it doubles the pressure on the record boundary) produced a single anomalous result row, `UNKNOWN COMMAND - SEE HELP`, only past a threshold. That row is the mainframe's *own* error text, which meant the tail of our input had been executed as a command — the overflow had crossed the record boundary and the excess bytes were being parsed as a fresh command record. Aligning a literal `HELP` at the boundary (48 `%` of filler) returned the engine's help text inside the search results table — the command channel was open and readable, and its output was being exfiltrated through the public search form.

From there it was ordinary legacy-system recon. `LIST` enumerated the datasets, and the audit log — the same "access nobody authorised" the brief describes — named the restricted dataset and showed the admin reading it. Entry 11 (`SYSADMIN … QUERY RESTRICTED_RECORDS RECORD_TYPE FLAG … SUCCESS`) told us both *where* the objective lived and *what query* reaches it; entry 12 (`GUEST … LOGIN ATTEMPT - PASSWORD=*** … FAILED`) was a leetspeak breadcrumb, not a credential. The final step was noticing the ACL is a string compare on the table token rather than a property of the resolved object: quoting the identifier moved it past the check while the parser still resolved it.

**Why the `%` runs were the measuring stick.** The app doubles every `%` before it reaches the engine, so `%` characters exert *twice* the pressure on the fixed-width record that ordinary bytes do. That made the boundary discoverable with precision: 49 `%` produced exactly one anomalous row (`UNKNOWN COMMAND - SEE HELP`) — the engine's own error text — proving the tail had crossed into a second command record, while 48 `%` plus a literal command aligned that command at byte zero of record two. Without the doubling behaviour the boundary would have to be brute-forced byte by byte; with it, the record width fell out of a single probe.

## What didn't work

| Attempt | Result | What it ruled out |
|---|---|---|
| SQLi on `/search` (`'`, `UNION SELECT`, `OR 1=1`) | "No records found", no SQL error | the search is parameterised at the SQL layer |
| ~85k wordlist attempts on `/api/login` | nothing | the front door is not the intended path |
| `QUERY RESTRICTED_RECORDS` directly | `ACCESS DENIED` (GUEST session) | the ACL blocks the raw token |
| `DEBUG CHECK USER` without a session token | needs a logged-in session | the `/api/command` route is a decoy gate |

### Where we got stuck

The admin console and `/api/login` were the slowest dead end: parameterised queries, only two valid users, and 10 s/20 s sleeps made brute force hopeless — ~85k attempts produced nothing. What unblocked it was abandoning the SQL mental model entirely and treating the search box as a *fixed-width record* interface, which the `/about` migration note and the 80-character warning had been pointing to all along. The `%`-doubling behaviour then handed us the measuring stick for the boundary.

## The breakthrough

The app doubles `%`, so runs of `%` double the pressure on the record boundary — and at 48 `%` the next bytes land exactly at the start of record two. `last_name = "%"*48 + "HELP"` therefore executes `HELP` as a mainframe command, and the engine's reply renders as extra table rows in the search results: command output exfiltrated through the public search form. One anomalous result row was enough to prove the overflow existed; aligning a known command at the boundary turned it from a crash into a read channel.

## Exploitation

### 1. Confirm the command boundary

```bash
# 49 '%' alone makes the engine emit an extra row: "UNKNOWN COMMAND - SEE HELP"
curl -s -X POST --data-urlencode "citizen_id=" \
  --data-urlencode "last_name=$(python3 -c 'print("%"*49)')" \
  http://TARGET:5000/search

# 48 '%' + a command executes that command
curl -s -X POST --data-urlencode "citizen_id=" \
  --data-urlencode "last_name=$(python3 -c 'print("%"*48+"HELP")')" \
  http://TARGET:5000/search
```

The public search builds `QUERY CITIZEN_RECORDS LAST_NAME <value>`; the app doubles `%`, so 48 `%` fill the remainder of record one exactly, and whatever follows lands at byte zero of record two.

`HELP` returns the command set:

```text
AVAILABLE COMMANDS:
HELP                  - DISPLAY THIS MESSAGE
STATUS                - SHOW SYSTEM STATUS AND UPTIME
LIST                  - LIST AVAILABLE DATA FILES
QUERY [FILE] [FIELD]  - RETRIEVE RECORDS FROM A DATA FILE
DEBUG CHECK USER      - INTERNAL
EXIT/QUIT/LOGOUT      - TERMINATE SESSION
```

`LIST` returns: `CITIZEN_RECORDS`, `ACCESS_LOG`, `SYSTEM_STATUS`.

### 2. Read the audit log (the "access nobody authorised")

```text
QUERY ACCESS_LOG                  # first 10 rows, all GUEST queries
QUERY ACCESS_LOG LOG_ID 11        # SYSADMIN … QUERY RESTRICTED_RECORDS RECORD_TYPE FLAG … SUCCESS
QUERY ACCESS_LOG LOG_ID 12        # GUEST … LOGIN ATTEMPT - PASSWORD=*** … FAILED
```

Entry 11 proves the objective lives in `RESTRICTED_RECORDS` and that `SYSADMIN` can read it. Entry 12 is a leetspeak login attempt (a red herring / story breadcrumb).

### 3. Bypass the dataset ACL

```text
QUERY RESTRICTED_RECORDS            → ACCESS DENIED          (GUEST session)
QUERY 'RESTRICTED_RECORDS'          → dataset returned
```

The access check compares the raw table token against `RESTRICTED_RECORDS`; quoting the identifier means the check misses it while the query parser still resolves the name — the check inspects the string as typed, while the parser inspects the string as resolved.

### 4. Reassemble the flag

```text
1  FLAG{M41nfr4m3_     SECTION_1
2  Br34ch_             SECTION_2
3  1n_Pr0gr3ss}        SECTION_3
```

## Capturing the flag

```text
$ # ordering the three TOP_SECRET records by ID and concatenating the data fields:
FLAG{M41nfr4m3_Br34ch_1n_Pr0gr3ss}
```

Validation: the three `TOP_SECRET` records carry `SECTION_1/2/3` markers and reassemble, in ID order, into a value matching the brief's `FLAG{TH7s_1s_H0w_F7a8_L00Ks}` shape.

## How we solved it — reasoning

An emulated "legacy" backend is a parser with its own rules. When a parameter is safely bound at the SQL layer but the value still reaches a fixed-width command record, the overflow *is* the injection primitive — and any access check that compares the raw token (not the resolved object) is bypassable by quoting it: `QUERY 'RESTRICTED_RECORDS'`. The two discarded models — SQL injection on `/search`, and brute-forcing the admin login — were both consistent with the surface but wrong for the implementation.

The clue that broke the deadlock was lexical, not technical: the mock returned `ERROR: NO SUCH TABLE` / `UNRECOGNIZED TOKEN` (a hand-written parser, not a RDBMS), and `/about` paired a "migration" note with an 80-character warning — the vocabulary of fixed-width records. Once we read the search box as a *mainframe console with a width limit*, the `%`-doubling behaviour became a measuring stick: at 48 `%` the next bytes land exactly at the start of record two, so a command placed there executes. The generalisable lesson is to match your attack to the *parser you are actually talking to*, not the one the UI resembles — the "search box" was really a mainframe console, and the "table name" ACL was really a string compare.

## Traps and gotchas

- **The search box is not SQL-injectable** — it is parameterised; the overflow happens in the mainframe command record, a layer below.
- **`%` is doubled by the app**, so it doubles the pressure on the record boundary — that is what makes the boundary measurable at 48.
- **The login timing split (10 s vs 20 s) is a username oracle**, not a path — brute force is hopeless by design.
- **The ACL is a raw string compare** — quoting the identifier moves it past the check while the parser still resolves it.
- **Entry 12's leetspeak "login attempt" is a breadcrumb, not a credential** — don't chase it.
- **The flag is split across three records, not one** — order by ID and concatenate the data fields; the `SECTION_1/2/3` markers are the ordering cue.
- **`/api/command` needs an in-memory session token from a login that sleeps 10–20 s per attempt** — the token gate is a decoy; the overflow path bypasses it entirely.

## Defending against this

- **Validate and length-cap every field that reaches the backend.** Reject input that does not fit the fixed-width record rather than truncating or overflowing — the overflow *is* the injection primitive here.
- **Never let a public form reach a command interface that accepts `DEBUG CHECK USER`-style internal commands without authentication and rate limiting.** The "door cut into the site" is precisely an internal command reachable from the anonymous search box.
- **Replace token-string ACLs with checks on the resolved object/record type**, and log denied access — quoting an identifier should never change an authorisation decision.
- **Gate the admin command console behind strong authentication and rate limiting** instead of an in-memory session token.
- **Eliminate the login timing oracle** (constant-work user lookups) so valid usernames cannot be enumerated through response-time differences.

## Appendix — mainframe command surface

```text
QUERY CITIZEN_RECORDS LAST_NAME <value>   # public search builds this
overflow (48 '%') -> second command       # HELP / LIST / QUERY / DEBUG CHECK USER
QUERY ACCESS_LOG LOG_ID 11                # SYSADMIN reading RESTRICTED_RECORDS
QUERY 'RESTRICTED_RECORDS'                # ACL bypass -> 3 TOP_SECRET records
```

## Tags

`command-injection`, `fixed-width-overflow`, `legacy-mainframe`, `access-control-bypass`, `flask`, `ctf`

---

*Evidence provenance: this write-up reconstructs the engagement on the original CSC lab instance (10.7.100.23), which expired at the end of the event; transcripts are the ones captured during the solve. The challenge has since been re-published on the ADFCSA 2026 Write-Ups board.*
