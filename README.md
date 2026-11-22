# CSC 154: DNS Security Simulation

A small Python client/server DNS application that shows the core idea of DNSSEC. The server returns **digitally signed** DNS records, and the client checks them against a pinned **trust anchor** before it accepts an IP address. Tampered, re-keyed, replayed or stale responses are rejected.

> DNSSEC provides **authenticity and integrity**, not confidentiality. Nothing in this project is encrypted.

**Team:** Samip Gurung, Swechha · **Docs:** [Plan](docs/PLAN.md) · [Architecture](docs/ARCHITECTURE.md) · [Design spec](docs/DESIGN.md)

**Contents:** [Set up](#how-to-set-up) · [Run the server](#how-to-run-the-server) · [Run clients](#how-to-run-clients) · [Attack demos](#how-to-run-the-attack-demos) · [Tests](#how-to-run-the-tests) · [Reference](#reference) · [About the design](#about-the-design) · [Troubleshooting](#troubleshooting)

## How to set up

You need Python 3.11 or newer and git. Run each command on its own, in order.

1. Get the code:

   ```
   git clone https://github.com/Samppii/csc154-dnssec-sim.git
   ```

   ```
   cd csc154-dnssec-sim
   ```

2. Create a virtual environment.

   Windows:

   ```
   python -m venv .venv
   ```

   Mac/Linux:

   ```
   python3 -m venv .venv
   ```

3. Activate it. Do this in **every** new terminal you open for this project.

   Windows (PowerShell):

   ```
   .venv\Scripts\activate
   ```

   Mac/Linux:

   ```
   source .venv/bin/activate
   ```

4. Install the dependencies:

   ```
   python -m pip install -r requirements.txt
   ```

5. Create the signing key and the client trust anchor:

   ```
   python -m dnssec.keys
   ```

   This writes `keys/zsk_private.pem`, `keys/zsk_public.pem` and `client_config/trust_anchor.txt`, and prints the `key_id`. These files are git-ignored and must never be committed. Running it again reuses the existing key.

   Optional: to encrypt the private key with a password, set `DNSSEC_KEY_PASSWORD` before this step, and set it again in every terminal that starts the server.

   Windows (PowerShell):

   ```
   $env:DNSSEC_KEY_PASSWORD = "choose-a-password"
   ```

   Mac/Linux:

   ```
   export DNSSEC_KEY_PASSWORD="choose-a-password"
   ```

   To replace the key with a new one (clients then use the new trust anchor that is written next to it):

   ```
   python -m dnssec.keys --force
   ```

## How to run the server

In terminal 1, with the venv active:

```
python server.py
```

It listens on `127.0.0.1:8053`, prints the `key_id` and the table of **signed vs routing fields**, then logs one `[QUERY]` and one `[RESPONSE]` line per request (also saved to `server.log`). Stop it with `Ctrl+C`.

## How to run clients

In terminal 2, with the venv active:

```
python client.py www.example.com
```

The client prints one line per validation check and shows the address only if all 11 pass:

```
www.example.com A
  ✅ message type is DNS_RESPONSE
  ✅ txid matches
  ...
  ✅ signature valid for 300 more seconds
  www.example.com A 192.168.1.10 (validated)
```

The other record in the zone:

```
python client.py mail.example.com
```

An unknown name gives `NXDOMAIN` and no address:

```
python client.py nope.example.com
```

A record type other than `A` gives `NOTIMP` and no address:

```
python client.py www.example.com AAAA
```

**Several clients at once:** open two terminals and give each a label, so the output is easy to tell apart:

```
python client.py www.example.com --label alice
```

```
python client.py mail.example.com --label bob
```

**Interactive mode:** keeps asking for `NAME [TYPE]` lines until you type `quit`:

```
python client.py --interactive --label bob
```

```
bob> www.example.com
bob> mail.example.com A
bob> quit
```

## How to run the attack demos

The MITM proxy sits between the client and the server and changes the replies. Keep the server running in terminal 1, start the proxy in terminal 3, and point the client at the proxy's port (8054).

The client command is the same for every mode:

```
python client.py www.example.com --server 127.0.0.1:8054
```

Run one mode at a time. Stop the proxy with `Ctrl+C` before starting the next one. In every attack the client ends with `UNTRUSTED RESPONSE: <reason>, address NOT accepted` and never shows the forged address.

**pass** (no attack, the answer is accepted as usual):

```
python mitm_proxy.py --mode pass
```

**modify-ip** (changes the address to 6.6.6.6). Client: `invalid signature (data was modified)`

```
python mitm_proxy.py --mode modify-ip
```

**modify-name** (changes the answer's name). Client: `answer does not match question`

```
python mitm_proxy.py --mode modify-name
```

**corrupt-sig** (flips one bit of the signature). Client: `invalid signature (data was modified)`

```
python mitm_proxy.py --mode corrupt-sig
```

**key-substitution** (forges the record with the attacker's own key and swaps in that public key). Client: `untrusted key (fingerprint ≠ trust anchor)`

```
python mitm_proxy.py --mode key-substitution
```

**wrong-txid** (changes the transaction ID). Client: `transaction ID mismatch`

```
python mitm_proxy.py --mode wrong-txid
```

**wrong-nonce** (changes the nonce). Client: `nonce mismatch (possible replay)`

```
python mitm_proxy.py --mode wrong-nonce
```

**strip-signature** (removes the signature, a downgrade attack). Client: `unsigned response rejected`

```
python mitm_proxy.py --mode strip-signature
```

**replay-stale** (replays an old, expired answer with the new transaction ID and nonce copied in). This one needs short signatures, so restart the server in terminal 1 with:

```
python server.py --validity 10
```

Then start the proxy:

```
python mitm_proxy.py --mode replay-stale
```

Run the client once: the answer is accepted and the proxy captures it. Wait more than 10 seconds and run the client again. Client: `signature expired (stale)`

## How to run the tests

```
python -m pytest -q
```

This runs the offline validator tests, the server, proxy and client tests, and the end-to-end tests that drive the real server, proxy and client for every attack mode.

## Reference

### Commands

| Command | Options |
|---|---|
| `python -m dnssec.keys` | `--force` make a new key pair |
| `python server.py` | `--host` (default `127.0.0.1`), `--port` (default `8053`), `--validity` seconds each signature is valid (default `300`) |
| `python client.py NAME [TYPE]` | `TYPE` defaults to `A`; `--server HOST:PORT` or just `PORT` (default `127.0.0.1:8053`); `--label NAME`; `--interactive` (then `NAME` is not needed) |
| `python mitm_proxy.py --mode MODE` | `--listen PORT` (default `8054`); `--upstream HOST:PORT` (default `127.0.0.1:8053`) |
| `python -m pytest -q` | runs every test |

The client exits with code 0 only when it showed a validated address.

### Ports

| Port | Used by |
|---|---|
| 8053 | DNS server |
| 8054 | MITM proxy |

### Zone

| Name | Type | Address |
|---|---|---|
| www.example.com | A | 192.168.1.10 |
| mail.example.com | A | 192.168.1.20 |

Stored in `zone.json`.

### Error codes

| Status | When | Client shows |
|---|---|---|
| `NXDOMAIN` | name not in the zone | the error, no address |
| `NOTIMP` | record type other than `A` | the error, no address |
| `FORMERR` | missing or invalid fields, bad JSON | the error, no address |
| `SERVFAIL` | unexpected server error | the error, no address |

Any other status is treated as tampering: `UNTRUSTED RESPONSE`, no address.

### Files that stay on your machine

`keys/`, `client_config/`, `server.log` and `.env` are git-ignored. Never commit keys, passwords or logs.

## About the design

**What is signed.** The server signs one line per record, `owner|type|rdata|ttl|inception|expiration|key_id`, with ECDSA P-256 and SHA-256. Because the validity window and the key ID are inside the signature, an attacker can neither extend an old signature nor claim it came from another key. The transaction ID, nonce and question are not signed; the client matches them against the query it sent. The server prints this signed vs routing table at startup. Full format and rules: [DESIGN.md section 2](docs/DESIGN.md#2-canonical-record-the-exact-bytes-that-get-signed).

**Why the trust anchor.** The server sends its public key with every answer, so the key alone proves nothing: an attacker can send their own. The client only trusts a key whose SHA-256 fingerprint equals the anchor in `client_config/trust_anchor.txt`, which it got out of band.

**The 11 checks.** The client checks, in order, and stops at the first failure: message type, transaction ID, nonce, question, status, answer matches the question, signature present, public key matches the trust anchor, key ID matches the trust anchor, signature over the rebuilt record, and validity window. Details and failure messages: [DESIGN.md section 6](docs/DESIGN.md#6-client-validation-order-matters-stop-at-first-failure).

**Limitations.** Nothing is encrypted (DNSSEC gives integrity, not confidentiality). Error responses are unsigned, so an attacker could fake a "name does not exist" answer, though never a fake address (real DNSSEC uses NSEC records for this). There is one key and no key rollover, and everything runs on localhost.

## Troubleshooting

**`.venv\Scripts\activate` is blocked on Windows** ("running scripts is disabled"): allow scripts for this terminal only, then activate again:

```
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```

**Port already in use:** start the server on another port, and point the client (or the proxy's `--upstream`) at it:

```
python server.py --port 8055
```

```
python client.py www.example.com --server 127.0.0.1:8055
```

**Every answer says `untrusted key`, even without the proxy:** the client's trust anchor does not match the server's key, usually because the key was replaced with `--force` while the server kept running, or the server runs on another machine. Restart the server, and if it runs on another machine, copy that machine's `client_config/trust_anchor.txt` to the client.

**`signature not yet valid` or `signature expired` without the proxy:** the client and server clocks differ. Up to 30 seconds of difference is allowed; sync the system clocks.

**`ERROR: no usable reply`:** the server (or proxy) is not running, or is on a different port than `--server`.

**Check marks show as `?`:** the terminal cannot display emoji. The checks still run the same way.

**Two tests fail on Windows:** `test_private_key_is_owner_only` and `test_force_over_world_readable_file_is_never_readable_by_others` in `tests/test_keys.py` check Unix file permissions (`0600`), which Windows does not have. All other tests pass.
