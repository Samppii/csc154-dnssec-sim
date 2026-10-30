"""Milestones, labels and issues for the CSC 154 DNS Security Simulation.

Run:  python3 .github/setup/create_github_items.py OWNER/REPO
"""

MILESTONES = [
    ("S0: Setup & Design", "2026-11-02T07:59:00Z",
     "Fri Oct 30 to Sun Nov 1. Repo, roles, and DESIGN.md locked (canonical format, schemas, signed-vs-routing fields, algorithm, validity rule)."),
    ("S1: Crypto Core & Offline Validation", "2026-11-09T07:59:00Z",
     "Mon Nov 2 to Sun Nov 8. Key mgmt, canonical record, sign + verify, pytest suite passing with NO networking (spec requires this order)."),
    ("S2: Networking & Protocol", "2026-11-16T07:59:00Z",
     "Mon Nov 9 to Sun Nov 15. TCP length-prefixed JSON, threaded server, client query + full validation pipeline, documented errors, logging."),
    ("S3: Attack Demos, Hardening & Docs (CODE FREEZE)", "2026-11-23T07:59:00Z",
     "Mon Nov 16 to Sun Nov 22. MITM tamper proxy, integration tests, edge cases, README. Code freeze end of sprint."),
    ("S4: Testing, Video, Report & Submission", "2026-11-29T07:59:00Z",
     "Mon Nov 23 to target Sat Nov 28 (HARD deadline Mon Nov 30). Fresh-clone tests, results matrix, 2-min video, 1 to 2 page report, Canvas submission."),
]

LABELS = [
    # area
    ("area: setup", "c5def5", "Repo, tooling, environment"),
    ("area: crypto", "5319e7", "Keys, canonical form, sign/verify"),
    ("area: server", "1d76db", "Authoritative DNS server"),
    ("area: client", "0e8a16", "DNS client + validation"),
    ("area: protocol", "006b75", "Wire format, framing, errors"),
    ("area: attack-demo", "b60205", "Tampering / replay demonstrations"),
    ("area: testing", "fbca04", "Unit + integration tests"),
    ("area: docs", "d4c5f9", "README, design docs"),
    ("area: video", "e99695", "2-minute demo video"),
    ("area: report", "f9d0c4", "1 to 2 page PDF report"),
    # rubric
    ("rubric: code 70", "000000", "Counts toward Code & functionality (70 pts)"),
    ("rubric: video 20", "555555", "Counts toward Video demonstration (20 pts)"),
    ("rubric: report+repo 10", "999999", "Counts toward Report & GitHub repo (10 pts)"),
    # owner
    ("owner: samip", "bfd4f2", "Samip leads"),
    ("owner: swechha", "fef2c0", "Swechha leads"),
    ("owner: both", "e4e669", "Pair / shared"),
    # priority
    ("P0: rubric must", "d93f0b", "Explicit spec requirement, missing it costs points"),
    ("P1: polish", "cccccc", "Makes it nicer; skip if time is short"),
]

S0, S1, S2, S3, S4 = (m[0] for m in MILESTONES)
CODE, VIDEO, REPORT = "rubric: code 70", "rubric: video 20", "rubric: report+repo 10"
SAM, SWE, BOTH = "owner: samip", "owner: swechha", "owner: both"
P0, P1 = "P0: rubric must", "P1: polish"

ISSUES = [
    # ---------------- S0 ----------------
    dict(m=S0, t="Register group on Canvas + confirm video rubric wording with professor",
         l=["area: setup", BOTH, P0, VIDEO],
         b="""Both partners join the same group under Canvas → People → Groups.

The DNS spec's video section says "encrypted message exchange, client-side decryption", which looks copied from the chat assignment. DNSSEC gives no confidentiality.

- [ ] Group registered on Canvas
- [ ] Email/ask the professor: OK to show signed (not encrypted) exchange + validation instead? Paste the answer here
"""),
    dict(m=S0, t="Repo scaffold: layout, .gitignore, requirements.txt, README skeleton",
         l=["area: setup", BOTH, P0, REPORT],
         b="""- [ ] Layout: `dnssec/` (shared module: crypto, canonical, protocol), `server.py`, `client.py`, `mitm_proxy.py`, `tests/`, `docs/`, `zone.json`
- [ ] `.gitignore` ignores `keys/`, `*.pem`, `.venv/`, `__pycache__/` (spec: **do not include private keys or passwords**)
- [ ] `requirements.txt` with pinned `cryptography` + `pytest`
- [ ] Python version noted (3.11+)
- [ ] README skeleton with section headings
- [ ] Branch + PR convention agreed (`sN/<issue#>-slug`, PR says `Closes #N`, partner reviews)
"""),
    dict(m=S0, t="Write docs/DESIGN.md: canonical format, message schemas, signed vs routing fields",
         l=["area: docs", "area: protocol", BOTH, P0, CODE],
         b="""Lock these before writing code (draft is in docs/PLAN.md):

- [ ] Algorithm: ECDSA P-256 or RSA-2048 PSS, **SHA-256** digest (required)
- [ ] Key ID = SHA-256 fingerprint of DER SubjectPublicKeyInfo
- [ ] Canonical record format, deterministic and documented, e.g. `owner|type|rdata|ttl|inception|expiration|key_id`. Must include owner, type, rdata **and the key identifier** (spec)
- [ ] Validity mechanism (inception/expiration window + skew tolerance)
- [ ] JSON schema for `DNS_QUERY` (type, transaction_id, name, record_type, nonce)
- [ ] JSON schema for `DNS_RESPONSE` (transaction_id, question, answer, TTL, key_id, public key/ref, signature, validity fields, status)
- [ ] Error response schema + status codes (NXDOMAIN, NOTIMP, FORMERR)
- [ ] Table: which response fields are signed vs used only for routing/processing (spec asks for this)
- [ ] Framing: TCP, 4-byte big-endian length prefix + UTF-8 JSON
"""),
    # ---------------- S1 ----------------
    dict(m=S1, t="Key management: generate, save, load key pair; export public key; compute key ID",
         l=["area: crypto", "area: server", SAM, P0, CODE],
         b="""- [ ] `python -m dnssec.keygen` creates `keys/zsk_private.pem` + `keys/zsk_public.pem`
- [ ] Private key PEM optionally encrypted with a password from env var (never hard-coded, never committed)
- [ ] Server loads the existing key if present, otherwise generates one
- [ ] Export public key (PEM) + compute key ID (SHA-256 of DER SPKI, hex)
- [ ] Write trust anchor file for the client (`client_config/trust_anchor.txt` = fingerprint)
- [ ] Private key never printed, logged, or transmitted
"""),
    dict(m=S1, t="Zone loader: zone.json with www/mail A records",
         l=["area: server", SAM, P0, CODE],
         b="""- [ ] `zone.json` with at least `www.example.com A 192.168.1.10`, `mail.example.com A 192.168.1.20` + TTLs
- [ ] Loader normalizes names (lowercase, strip trailing dot)
- [ ] Lookup returns record or a not-found / unsupported-type signal
"""),
    dict(m=S1, t="Canonical record function (shared by server + client)",
         l=["area: crypto", BOTH, P0, CODE],
         b="""- [ ] `canonical(record, key_id, inception, expiration) -> bytes` in `dnssec/canonical.py`
- [ ] Deterministic: same input → same bytes every time; order fixed; normalization documented
- [ ] Rejects/escapes the `|` separator inside fields
- [ ] Unit tests: determinism, normalization, any field change → different bytes
"""),
    dict(m=S1, t="Sign function: sign canonical record with private key (SHA-256)",
         l=["area: crypto", "area: server", SAM, P0, CODE],
         b="""- [ ] `sign_record(record, private_key, key_id, validity_seconds) -> {signature_b64, inception, expiration, key_id}`
- [ ] Signature covers the **complete canonical record and the key identifier** (spec)
- [ ] SHA-256 digest
- [ ] Signature base64-encoded for JSON
"""),
    dict(m=S1, t="Validation function: trust anchor → canonical rebuild → signature → validity",
         l=["area: crypto", "area: client", SWE, P0, CODE],
         b="""`validate_response(resp, trust_anchor) -> ValidationResult` with one pass/fail entry per check (so the video can print ✅/❌ lines).

- [ ] Public key in response hashes to the trust-anchor fingerprint, otherwise reject (**never auto-trust an unknown key**)
- [ ] `key_id` in response == trust anchor
- [ ] Rebuild the canonical record from the response fields and verify the signature (SHA-256)
- [ ] Current time within [inception − skew, expiration], otherwise stale / not yet valid
- [ ] Missing signature → reject (no unsigned responses)
- [ ] Clear human-readable reason for each failure
"""),
    dict(m=S1, t="Offline test suite (before networking): valid + every tamper case",
         l=["area: testing", "area: crypto", SWE, P0, CODE],
         b="""The spec explicitly says to test these **before networking is added**.

- [ ] valid signature → accepted
- [ ] modified record (name) → rejected
- [ ] modified record type → rejected
- [ ] modified IP address → rejected
- [ ] incorrect key (different keypair) → rejected
- [ ] key substitution (attacker key + attacker signature) → rejected by trust anchor
- [ ] corrupted signature (flip a byte) → rejected
- [ ] expired signature → rejected; not-yet-valid → rejected
- [ ] missing signature → rejected
- [ ] `pytest -q` green; screenshot saved for the report
"""),
    # ---------------- S2 ----------------
    dict(m=S2, t="Framing helper: length-prefixed JSON send/recv over TCP",
         l=["area: protocol", BOTH, P0, CODE],
         b="""- [ ] `send_msg(sock, obj)` / `recv_msg(sock)` in `dnssec/protocol.py`
- [ ] 4-byte big-endian length prefix, max message size (e.g. 64 KB)
- [ ] Handles partial reads, closed connections, invalid JSON
- [ ] Unit test with a socketpair
"""),
    dict(m=S2, t="Server: threaded TCP server answering DNS_QUERY with signed DNS_RESPONSE",
         l=["area: server", SAM, P0, CODE],
         b="""- [ ] `python server.py --host 127.0.0.1 --port 8053`
- [ ] One thread per client connection (multiple clients for the video)
- [ ] Parse query, look up name/type, sign, return response with: transaction_id, question, answer (name, type, address), TTL, key_id, public key, signature, inception/expiration, status `SUCCESS`
- [ ] Echo transaction_id + nonce
- [ ] Private key stays local
"""),
    dict(m=S2, t="Server: documented error responses (NXDOMAIN, NOTIMP, FORMERR)",
         l=["area: server", "area: protocol", SAM, P0, CODE],
         b="""- [ ] Unknown name → `status: NXDOMAIN`, no address
- [ ] Unsupported record type (e.g. AAAA, MX) → `status: NOTIMP`
- [ ] Malformed / missing fields → `status: FORMERR`
- [ ] Error codes documented in DESIGN.md + README
"""),
    dict(m=S2, t="Server: logging of queries/responses + signed-field annotation",
         l=["area: server", SAM, P0, CODE],
         b="""- [ ] Log every incoming query (client addr, txid, name, type)
- [ ] Log every outgoing response (status, address, key_id, signature prefix)
- [ ] **Never** log the private key
- [ ] On startup (or per response) print which fields are signed vs routing-only (spec asks the server to identify this)
"""),
    dict(m=S2, t="Client: build + send query (random txid & nonce), receive response",
         l=["area: client", SWE, P0, CODE],
         b="""- [ ] `python client.py www.example.com A [--server 127.0.0.1:8053]`
- [ ] Query has type, transaction_id, name, record_type, nonce (from `secrets`)
- [ ] Timeout + clear error if the server is unreachable
"""),
    dict(m=S2, t="Client: full validation pipeline on network responses; show IP only if ALL checks pass",
         l=["area: client", SWE, P0, CODE],
         b="""Check order + per-check ✅/❌ output:

- [ ] transaction_id matches
- [ ] nonce matches
- [ ] name + record type match the question
- [ ] status SUCCESS (else show the error, no IP)
- [ ] trust anchor (public key fingerprint + key_id)
- [ ] signature over the canonical record
- [ ] validity period
- [ ] Display the IP **only** after all pass; otherwise "UNTRUSTED RESPONSE: <reason>" and no IP
- [ ] Client never invents an IP / never accepts unsigned
"""),
    dict(m=S2, t="Client: interactive mode + run multiple clients at once",
         l=["area: client", SWE, P1, VIDEO],
         b="""- [ ] `python client.py --interactive` REPL (`> www.example.com A`)
- [ ] Optional `--name alice` label in output so two terminals look distinct on video
- [ ] Verified two clients querying concurrently against one server
"""),
    # ---------------- S3 ----------------
    dict(m=S3, t="MITM tamper proxy with attack modes",
         l=["area: attack-demo", SAM, P0, CODE, VIDEO],
         b="""`python mitm_proxy.py --listen 8054 --upstream 8053 --mode <mode>` sits between client and server and rewrites responses.

- [ ] `pass` (no change, sanity)
- [ ] `modify-ip`
- [ ] `modify-name`
- [ ] `corrupt-sig`
- [ ] `key-substitution` (attacker generates own key, re-signs, swaps public key)
- [ ] `replay-stale` (captures a response, replays it after expiry; use short `--validity` on the server for the demo)
- [ ] `wrong-txid`, `wrong-nonce`
- [ ] `strip-signature`
- [ ] Proxy prints what it changed (looks good on video)
"""),
    dict(m=S3, t="Integration tests: server + proxy + client for every attack mode",
         l=["area: testing", "area: attack-demo", SWE, P0, CODE],
         b="""- [ ] pytest fixture starts the server (and proxy) on random ports
- [ ] Happy path → IP accepted
- [ ] Each proxy mode → rejected with the expected reason
- [ ] NXDOMAIN / NOTIMP → no IP
- [ ] Two concurrent clients both succeed
"""),
    dict(m=S3, t="Hardening: timeouts, malformed input, oversized messages, bad base64",
         l=["area: protocol", BOTH, P1, CODE],
         b="""- [ ] Server survives garbage input, wrong JSON, huge length prefix
- [ ] Client handles bad base64 / missing fields with a clear rejection (no stack trace)
- [ ] Socket timeouts on both sides
"""),
    dict(m=S3, t="README with exact execution instructions",
         l=["area: docs", SWE, P0, REPORT],
         b="""Spec: "README with **exact** execution instructions".

- [ ] Prereqs (Python version), venv, `pip install -r requirements.txt`
- [ ] Key generation + where the trust anchor goes
- [ ] Start server, run client(s), interactive mode
- [ ] Run each attack via the proxy (copy-paste commands)
- [ ] Run tests
- [ ] Canonical format + signed-field table (or link to DESIGN.md)
- [ ] Troubleshooting (port in use, wrong trust anchor, clock skew)
"""),
    dict(m=S3, t="Code freeze cleanup: docstrings, no keys in repo or history",
         l=["area: setup", BOTH, P0, REPORT],
         b="""- [ ] `git log --all -- '*.pem' keys/` is empty (no private keys ever committed)
- [ ] Docstrings on public functions, dead code removed
- [ ] Tag `v1.0-rc`
"""),
    # ---------------- S4 ----------------
    dict(m=S4, t="Fresh-clone test on both laptops following README verbatim",
         l=["area: testing", BOTH, P0, REPORT],
         b="""- [ ] Samip's machine: clone → README steps → everything works
- [ ] Swechha's machine: same
- [ ] Fix any README gaps found
"""),
    dict(m=S4, t="Test results matrix + screenshots for the report",
         l=["area: testing", "area: report", SWE, P0, REPORT],
         b="""- [ ] Table: test → expected → actual → pass/fail (offline + integration + attacks)
- [ ] Screenshots: pytest run, happy path, 2 to 3 attack rejections, NXDOMAIN
"""),
    dict(m=S4, t="Video script + shot list (≤ 2:00)",
         l=["area: video", SAM, P0, VIDEO],
         b="""Must show (rubric): server running, **multiple clients**, query/response, validation (authenticity/integrity), at least one error/security test.

- [ ] Script follows the shot list in docs/PLAN.md
- [ ] Terminal layout planned (server | proxy | client A | client B), large font
- [ ] Closing line: DNSSEC = authenticity + integrity, not confidentiality (covers the "encrypted exchange" wording)
"""),
    dict(m=S4, t="Record + edit + upload video",
         l=["area: video", SAM, P0, VIDEO],
         b="""- [ ] Record (both partners visible/heard if required)
- [ ] Edit to ≤ 2:00, captions on the attack names
- [ ] Upload, link works while logged out
"""),
    dict(m=S4, t="Report PDF (1 to 2 pages)",
         l=["area: report", BOTH, P0, REPORT],
         b="""- [ ] Design (architecture, algorithm, canonical format)
- [ ] Signing + verification process (the rubric calls it "encryption and decryption process"; explain that DNSSEC signs, it doesn't encrypt)
- [ ] Testing results (matrix from the results issue)
- [ ] Challenges
- [ ] Limitations: no confidentiality, single key (no KSK/ZSK chain to a root), no authenticated denial (NSEC), txid/nonce not signed, toy zone, clock dependence
- [ ] ≤ 2 pages, exported to PDF
"""),
    dict(m=S4, t="Repo polish + final tag",
         l=["area: docs", BOTH, P0, REPORT],
         b="""- [ ] Clean structure, README on top, docs/ linked
- [ ] Report PDF + video link referenced in README
- [ ] Tag `v1.0`
- [ ] Repo visibility/access OK for the grader
"""),
    dict(m=S4, t="Submission checklist (target Sat Nov 28, hard deadline Mon Nov 30)",
         l=["area: setup", BOTH, P0, CODE, VIDEO, REPORT],
         b="""- [ ] ZIP: server code, client code, crypto module, requirements.txt, README. **No private keys or passwords** (unzip and check)
- [ ] 2-minute video uploaded
- [ ] 1 to 2 page PDF report
- [ ] GitHub repo link
- [ ] All four submitted on Canvas, confirmation screenshot
"""),
]
