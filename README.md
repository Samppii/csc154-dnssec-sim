# CSC 154 — DNS Security Simulation

A small Python client/server DNS application that shows the core idea of DNSSEC. The server returns **digitally signed** DNS records, and the client checks them against a pinned **trust anchor** before it accepts an IP address. Tampered, re-keyed, replayed or stale responses are rejected.

> DNSSEC provides **authenticity and integrity**, not confidentiality. Nothing in this project is encrypted.

**Team:** Samip Gurung, Swechha · **Plan:** [docs/PLAN.md](docs/PLAN.md) · **Design:** docs/DESIGN.md (S0)

## Setup
_TODO (#README issue)_

## Run the server
## Run clients
## Attack demos
## Tests
## Troubleshooting
