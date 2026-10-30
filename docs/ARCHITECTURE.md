# Architecture

## 1. What we're building, in one paragraph

An **authoritative DNS server** holds a small zone (`www.example.com`, `mail.example.com`) and a **private signing key**. When a **client** asks for a record, the server returns the answer plus a **signature** over a canonical form of that record. The client has been configured ahead of time with a **trust anchor**: the SHA-256 fingerprint of the server's public key. The client only shows the IP address if the key matches the trust anchor, the signature verifies, the signature is still within its validity window, and the transaction ID and nonce match what it sent. A **MITM proxy** sits between them for the demo and tampers with responses to show that every attack is caught.

DNSSEC gives **authenticity and integrity**. It does **not** give confidentiality, so nothing here is encrypted.

## 2. Components

```mermaid
flowchart LR
    subgraph ServerHost["Server machine"]
        Z[(zone.json)]
        K[(keys/zsk_private.pem<br/>never leaves)]
        S[server.py<br/>threaded TCP :8053]
        Z --> S
        K --> S
    end

    subgraph ClientHost["Client machine(s)"]
        TA[(client_config/<br/>trust_anchor.txt)]
        C1[client.py (alice)]
        C2[client.py (bob)]
        TA --> C1
        TA --> C2
    end

    P[mitm_proxy.py :8054<br/>demo only, tampers]

    C1 -- "DNS_QUERY (direct)" --> S
    C2 -- "DNS_QUERY" --> P
    P -- "forwards" --> S
    S -- "signed DNS_RESPONSE" --> P
    P -- "possibly modified" --> C2
```

| Component | File(s) | Owns | Never does |
|---|---|---|---|
| Shared crypto/protocol package | `dnssec/` | key load/save, key ID, canonical form, sign, verify, framing | network policy, UI |
| Server | `server.py` | zone lookup, signing, error codes, logging | send or log the private key |
| Client | `client.py` | building queries, the full validation pipeline, per-check output | trust an unknown key, show an IP before all checks pass |
| MITM proxy | `mitm_proxy.py` | rewriting responses in one of N attack modes | n/a (it's the attacker) |
| Key tool | `python -m dnssec.keys` | generating the key pair + writing the trust anchor | n/a |

## 3. Package layout

```
csc154-dnssec-sim/
├── dnssec/
│   ├── __init__.py
│   ├── keys.py         # generate/save/load keypair, public key export, key_id()
│   ├── zone.py         # load zone.json, normalize names, lookup()
│   ├── canonical.py    # canonical(record, key_id, inception, expiration) -> bytes
│   ├── signer.py       # sign_record(...) -> rrsig dict           (server side)
│   ├── validator.py    # validate_response(...) -> ValidationResult (client side)
│   └── protocol.py     # send_msg / recv_msg (4-byte length + JSON), message builders
├── server.py
├── client.py
├── mitm_proxy.py
├── zone.json
├── client_config/      # trust_anchor.txt (generated; git-ignored)
├── keys/               # private + public PEM (generated; git-ignored)
├── tests/
│   ├── test_canonical.py
│   ├── test_sign_verify.py   # offline tamper suite (S1)
│   ├── test_protocol.py
│   └── test_integration.py   # server + proxy + client (S3)
├── docs/  (PLAN, ARCHITECTURE, DESIGN)
├── requirements.txt
└── README.md
```

Rule of thumb: **anything both sides need lives in `dnssec/`**, and the canonical function especially. If the server and client each had their own copy, one tiny difference would break every signature.

## 4. Request flow (happy path)

```mermaid
sequenceDiagram
    autonumber
    participant C as client.py
    participant S as server.py
    Note over C: load trust_anchor.txt
    C->>C: txid = random, nonce = random
    C->>S: DNS_QUERY {txid, nonce, name, record_type}
    S->>S: lookup(name, type) in zone
    S->>S: inception = now, expiration = now + 300
    S->>S: data = canonical(record, key_id, inception, expiration)
    S->>S: signature = Sign_priv(SHA-256(data))
    S-->>C: DNS_RESPONSE {txid, nonce, question, answer, rrsig, dnskey}
    C->>C: ① txid matches ② nonce matches ③ question matches
    C->>C: ④ status == SUCCESS
    C->>C: ⑤ SHA-256(dnskey) == trust anchor ⑥ rrsig.key_id == trust anchor
    C->>C: ⑦ rebuild canonical, verify signature
    C->>C: ⑧ inception ≤ now ≤ expiration
    C->>C: all ✅ → print IP. Any ❌ → "UNTRUSTED RESPONSE: reason", no IP
```

## 5. Trust model

```mermaid
flowchart TB
    subgraph Trusted
        TA["Trust anchor<br/>(fingerprint pinned in client config)"]
        PK["Server private key<br/>(server disk only)"]
    end
    subgraph Untrusted["Untrusted: anything on the wire"]
        R["DNS_RESPONSE fields"]
        DK["dnskey in the response"]
    end
    DK -- "accepted only if SHA-256(DER) == TA" --> TA
    R -- "accepted only if signature verifies with that key" --> DK
    PK -. "produces signatures" .-> R
```

- Everything that arrives over the network is untrusted until it's checked.
- The public key may travel with the response, but it is just a claim. It only becomes trusted when its fingerprint equals the pinned trust anchor. That one rule is what defeats key substitution.
- Real DNSSEC chains trust up to the root's key (DS → DNSKEY → … → root). We pin one key directly, and the report lists that as a limitation.

## 6. What is signed vs. what is routing

| Field | Signed | Why |
|---|---|---|
| `answer.name`, `answer.record_type`, `answer.address`, `answer.ttl` | ✅ | the actual DNS data |
| `rrsig.inception`, `rrsig.expiration` | ✅ | so an attacker can't extend an old signature |
| `rrsig.key_id` | ✅ | binds the signature to one key (spec requirement) |
| `rrsig.signature` | n/a | it *is* the signature |
| `dnskey.public_key_pem` | ❌ | verified by fingerprint against the trust anchor instead |
| `type`, `transaction_id`, `nonce`, `status`, `question` | ❌ | matching/routing; checked by equality with what the client sent |

Leaving the transaction ID and nonce unsigned mirrors real DNSSEC, where the RRSIG covers the record set and not the DNS header. The consequence is that an attacker could put a *captured, still-valid* signed record into a response with fresh IDs, and the client would accept it. That's fine, because the record is genuine. Once its validity window passes, the client rejects it as stale. We explain this in the report.

## 7. Threat model → defense → demo

| Attack | Who does it | Defense in the client | Demo mode |
|---|---|---|---|
| Change the IP address | on-path attacker | signature check | `modify-ip` |
| Change the name/type | on-path attacker | question match + signature | `modify-name` |
| Corrupt the signature | on-path attacker / noise | signature check | `corrupt-sig` |
| Re-sign with attacker key, send attacker pubkey | on-path attacker | trust-anchor fingerprint | `key-substitution` |
| Replay an old response | on-path attacker | validity window (+ txid/nonce mismatch for raw replays) | `replay-stale` |
| Mismatched transaction ID / nonce | off-path spoofing attempt | equality checks | `wrong-txid`, `wrong-nonce` |
| Strip the signature (downgrade) | on-path attacker | unsigned responses are always rejected | `strip-signature` |
| Unknown name / bad type | normal error | documented error code, no IP | (no proxy needed) |

## 8. Out of scope (state these in the report)

Confidentiality (DoT/DoH territory), a chain of trust to a root, KSK/ZSK key rollover, authenticated denial of existence (NSEC/NSEC3), recursive resolvers and caching, the real DNS wire format, UDP retransmission.
