# CSC 154: DNS Security Simulation: Project Plan

**Team:** Samip Gurung + Swechha
**Hard deadline:** Mon Nov 30, 2026 · **Target submit:** Sat Nov 28 (2-day buffer)
**Dev window:** Nov 2 to Nov 22 (3 weeks, code freeze Sun Nov 22)
**Test / video / report window:** Nov 23 to Nov 30 (8 days, Thanksgiving Thu Nov 26)

## Rubric → where the points come from

| Rubric item | Points | Covered by |
|---|---|---|
| Code & functionality: DNS query/response + validation | 70 | Sprints 1 to 3 |
| Video: server + clients running, query/response, authenticity/integrity | 20 | Sprint 4 (#video) |
| Report (1 to 2 pg) + GitHub repo/README | 10 | Sprint 3 README, Sprint 4 report + repo polish |

Every "must" in the spec is an acceptance-criteria checkbox on some issue. If an issue is closed, its spec lines are done.

## Phases (= GitHub milestones / sprints)

| Sprint | Dates | Goal | Exit criteria |
|---|---|---|---|
| **S0: Setup & Design** | Fri Oct 30 to Sun Nov 1 | Repo, roles, design locked | DESIGN.md merged: canonical format, message schemas, signed-vs-routing table, algorithm, validity rule |
| **S1: Crypto Core & Offline Validation** | Mon Nov 2 to Sun Nov 8 | Sign + verify work with no network | `pytest` passes: valid, modified name/type/IP, wrong key, corrupt sig, expired, not-yet-valid |
| **S2: Networking & Protocol** | Mon Nov 9 to Sun Nov 15 | End-to-end query → signed response → validated IP | Two clients query the server at the same time; unknown name / bad type return documented errors |
| **S3: Attack Demos, Hardening & Docs** | Mon Nov 16 to Sun Nov 22 | Prove tampering is detected; README done | Every attack mode in the MITM proxy is rejected with a clear message; README works from a fresh clone. **CODE FREEZE** |
| **S4: Testing, Video, Report, Submit** | Mon Nov 23 to Mon Nov 30 | Ship | ZIP + video + PDF + GitHub link on Canvas by Sat Nov 28 |

## Key design decisions (draft, finalize in S0)

- **Language:** Python 3.11+, `cryptography` library only (no hand-rolled crypto).
- **Algorithm:** ECDSA P-256 + SHA-256 (or RSA-PSS 2048 + SHA-256; either is allowed; pick one and document it).
- **Key ID / trust anchor:** SHA-256 fingerprint of the public key's DER SubjectPublicKeyInfo. The client ships with this fingerprint and rejects any other key, even one that arrives in the response.
- **Canonical record (signed bytes):**
  `owner|type|rdata|ttl|inception|expiration|key_id`: lowercase owner name with no trailing dot, UTF-8, fixed field order. This covers the spec minimum (owner, type, rdata) plus the key identifier and validity window, so changing any of them breaks the signature.
- **Validity / stale data:** each signature carries `inception` and `expiration` (Unix seconds, e.g. 300 s window). The client rejects anything outside the window, with a small allowance for clock skew.
- **Transport:** TCP, 4-byte length prefix + JSON. Threaded server so multiple clients work.
- **Transaction ID + nonce:** random values from `secrets`, echoed by the server, and the client checks both match. These are routing/matching fields, *not* signed. This mirrors real DNSSEC, where the record signature doesn't cover the DNS header. We note that as a limitation and lean on the validity window against replay.
- **Errors:** `NXDOMAIN` (unknown name), `NOTIMP` (unsupported type), `FORMERR` (malformed query). Errors carry no address, and the client never invents one.
- **Private key** stays in `keys/` (git-ignored) and is never sent or logged.

### Signed vs routing fields

| Field | Signed? | Purpose |
|---|---|---|
| name, record_type, address, ttl | ✅ | the DNS answer |
| inception, expiration | ✅ | stale-data protection |
| key_id | ✅ | binds the signature to one key |
| signature | n/a | the RRSIG itself |
| public_key | ❌ (checked against trust anchor) | lets the client verify |
| type, transaction_id, nonce, status | ❌ | matching / routing |

## Attack & failure demos (MITM proxy modes, S3)

| Mode | What it does | Expected client result |
|---|---|---|
| `modify-ip` | changes `address` | ❌ signature invalid |
| `modify-name` | changes `name` | ❌ name mismatch / signature invalid |
| `corrupt-sig` | flips a byte in the signature | ❌ signature invalid |
| `key-substitution` | attacker re-signs with their own key and sends their own public key | ❌ key not trusted (trust-anchor mismatch) |
| `replay-stale` | replays a captured response after it expired | ❌ signature expired |
| `wrong-txid` / `wrong-nonce` | change the echoed IDs | ❌ transaction/nonce mismatch |
| `strip-signature` | removes the signature | ❌ unsigned response rejected |
| (server) unknown domain / bad type | n/a | ⚠️ documented error, no IP shown |

## Split of work

- **Samip:** key management, signing, server, MITM/attack proxy, video.
- **Swechha:** validation module, offline tests, client, integration tests, README.
- **Both:** design doc, framing protocol, hardening, report, final checks.

Workflow: one branch per issue (`s1/8-validate-fn`), open a PR that says `Closes #N`, and the partner reviews before merge. Short sync Sunday night at the end of each sprint.

## Video (2:00 max): shot list

1. 0:00 to 0:15 Architecture slide: server, trust anchor, signed records.
2. 0:15 to 0:45 Start the server, then two clients query `www` and `mail` side by side, showing ✅ per-check output and the IP.
3. 0:45 to 1:35 Run the MITM proxy: modify-ip, key-substitution, replay-stale, corrupt-sig, each rejected ❌ with its reason.
4. 1:35 to 1:50 Unknown domain → NXDOMAIN, no IP.
5. 1:50 to 2:00 Close: "DNSSEC gives authenticity and integrity, not confidentiality, so nothing here is encrypted."

> The rubric text for the video was copy-pasted from the chat assignment ("encrypted message exchange, client-side decryption"). Ask the professor early (S0) and cover it in the video with line 5.

## Report (1 to 2 pages)

Design → signing/verification flow (with the canonical format) → test-results table → challenges → limitations (no confidentiality, single key with no KSK/ZSK chain of trust, no NSEC/authenticated denial, header IDs unsigned, toy zone, clock dependence).
