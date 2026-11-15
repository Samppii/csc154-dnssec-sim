# Design Spec (v1, draft for issue #3)

This is the contract between the server and the client. If you change something here, change it in both, and in the tests.

## 1. Crypto choices

| Item | Choice | Notes |
|---|---|---|
| Library | `cryptography` (pyca) | no hand-rolled crypto |
| Signature algorithm | **ECDSA P-256** (`ec.SECP256R1()`) | spec allows ECDSA with a documented curve, or RSA ≥ 2048 |
| Digest | **SHA-256** | required by the spec |
| Algorithm label in messages | `"ECDSA-P256-SHA256"` | |
| Key ID / trust anchor | `sha256(public_key DER SubjectPublicKeyInfo).hexdigest()` | 64 hex chars |
| Private key file | `keys/zsk_private.pem`, PKCS8, encrypted if `DNSSEC_KEY_PASSWORD` is set | git-ignored |
| Public key file | `keys/zsk_public.pem` | git-ignored (regenerated per machine) |
| Trust anchor file | `client_config/trust_anchor.txt` | one line: the key ID |

> If we switch to RSA-PSS: `rsa.generate_private_key(public_exponent=65537, key_size=2048)` and `padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)`. Update this table and the label.

## 2. Canonical record (the exact bytes that get signed)

```
<owner>|<type>|<rdata>|<ttl>|<inception>|<expiration>|<key_id>
```

Example:

```
www.example.com|A|192.168.1.10|300|1764300000|1764300300|3f9a…c21e
```

Rules, so it's deterministic:

1. `owner`: lowercase, surrounding whitespace removed, one trailing `.` removed.
2. `type`: uppercase (`A`).
3. `rdata`: the IPv4 address in dotted-quad form, exactly as stored in the zone.
4. `ttl`, `inception`, `expiration`: base-10 integers, no padding. Times are Unix seconds (UTC).
5. `key_id`: lowercase hex.
6. No field may contain `|`. If one does, raise `ValueError` (never escape silently).
7. Encode the final string as UTF-8 bytes. No trailing newline.

That covers everything the spec requires (owner, type, rdata) plus the key identifier and the validity window.

## 3. Transport

- TCP. Server listens on **127.0.0.1:8053** by default; the MITM proxy listens on **8054**. (Don't use 5353, which macOS uses for mDNS.)
- Framing: **4-byte big-endian unsigned length**, then that many bytes of UTF-8 JSON.
- Max message: 65,536 bytes. Anything larger means close the connection.
- One query → one response → the client closes. The server handles each connection in its own thread.

## 4. Messages

### 4.1 Query (client → server)

```json
{
  "type": "DNS_QUERY",
  "transaction_id": "9f2c1a7e",
  "nonce": "Qm3x0fZr8pH0cJm1kL2v9w",
  "name": "www.example.com",
  "record_type": "A"
}
```

- `transaction_id`: `secrets.token_hex(4)`
- `nonce`: `secrets.token_urlsafe(16)`

### 4.2 Success response (server → client)

```json
{
  "type": "DNS_RESPONSE",
  "transaction_id": "9f2c1a7e",
  "nonce": "Qm3x0fZr8pH0cJm1kL2v9w",
  "status": "SUCCESS",
  "question": { "name": "www.example.com", "record_type": "A" },
  "answer":   { "name": "www.example.com", "record_type": "A", "address": "192.168.1.10", "ttl": 300 },
  "rrsig": {
    "algorithm": "ECDSA-P256-SHA256",
    "key_id": "3f9a…c21e",
    "inception": 1764300000,
    "expiration": 1764300300,
    "signature": "<base64>"
  },
  "dnskey": {
    "key_id": "3f9a…c21e",
    "public_key_pem": "-----BEGIN PUBLIC KEY-----\n…"
  }
}
```

### 4.3 Error response

```json
{
  "type": "DNS_RESPONSE",
  "transaction_id": "9f2c1a7e",
  "nonce": "Qm3x0fZr8pH0cJm1kL2v9w",
  "status": "NXDOMAIN",
  "question": { "name": "nope.example.com", "record_type": "A" },
  "error": "name does not exist in zone"
}
```

| Status | When | Client shows |
|---|---|---|
| `SUCCESS` | name + type found, signed | IP (only if validation passes) |
| `NXDOMAIN` | name not in zone | `NXDOMAIN: <error>`, no IP |
| `NOTIMP` | record type other than `A` | `NOTIMP: <error>`, no IP |
| `FORMERR` | missing/invalid fields, bad JSON | `FORMERR: <error>`, no IP |
| `SERVFAIL` | unexpected server exception | `SERVFAIL`, no IP |

Error responses are unsigned. That's safe because they never carry an address and the client never invents one. (Real DNSSEC signs denials with NSEC, which is out of scope.) Because `status` and `error` are unsigned server text, the validator strips control characters from them before they reach any message the client prints, so a malicious server can't inject terminal escapes.

## 5. Server behavior

1. On start: load or generate the keys, compute `key_id`, load the zone, and print:
   - listen address, `key_id`, algorithm
   - the **signed vs. routing fields** table (spec asks the server to identify these)
2. Per connection: `recv_msg` → validate the query shape → lookup → build a response (sign at query time, `--validity` seconds, default 300) → `send_msg` → close.
3. Log lines (stdout, also `server.log`):
   ```
   [QUERY]    10.0.0.5:51234 txid=9f2c1a7e www.example.com A
   [RESPONSE] txid=9f2c1a7e SUCCESS 192.168.1.10 key_id=3f9a… sig=MEUCIQ…(trunc)
   ```
   Never log the private key or the password.

## 6. Client validation (order matters, stop at first failure)

| # | Check | Fail message |
|---|---|---|
| 1 | `type == "DNS_RESPONSE"` | `bad message type` |
| 2 | `transaction_id` equals sent | `transaction ID mismatch` |
| 3 | `nonce` equals sent | `nonce mismatch (possible replay)` |
| 4 | `question` equals what we asked | `question mismatch` |
| 5 | `status == "SUCCESS"` (else show the status, stop, no IP) | `server returned NXDOMAIN …` |
| 6 | `answer` present and name/type match the question | `answer does not match question` |
| 7 | `rrsig` and `rrsig.signature` present | `unsigned response rejected` |
| 8 | `sha256(DER(dnskey)) == trust_anchor` | `untrusted key (fingerprint ≠ trust anchor)` |
| 9 | `rrsig.key_id == trust_anchor` | `key ID mismatch` |
| 10 | signature verifies over the rebuilt canonical record | `invalid signature (data was modified)` |
| 11 | `inception - 30 ≤ now ≤ expiration` (30 s skew) | `signature expired (stale)` / `signature not yet valid` |

Output format:

```
[alice] www.example.com A
  ✅ txid matches
  ✅ nonce matches
  …
  ❌ invalid signature (data was modified)
  UNTRUSTED RESPONSE: address NOT accepted
```

## 7. CLI

```
python -m dnssec.keys [--force]                      # make keys + trust anchor
python server.py [--host 127.0.0.1] [--port 8053] [--validity 300]
python client.py NAME [TYPE] [--server 127.0.0.1:8053] [--label alice]
python client.py --interactive [--label bob]
python mitm_proxy.py --mode MODE [--listen 8054] [--upstream 127.0.0.1:8053]
python -m pytest -q
```

MITM modes: `pass, modify-ip, modify-name, corrupt-sig, key-substitution, replay-stale, wrong-txid, wrong-nonce, strip-signature`.
