# RSA-2048 Watch

A tiny GitHub Pages site tracking which major sites still present RSA-2048 certificates, and when they stop. Also how far each one is towards post-quantum: PQ key exchange (hybrid ML-KEM) and PQ certificates (ML-DSA).

- `probe.py` runs five TLS handshakes per host with `openssl s_client`: a default client, an RSA-only client, an ECDSA-only client (steered with `-sigalgs` and TLS 1.2 cipher lists), a TLS 1.2 client offering only static-RSA key exchange, and a TLS 1.3 client accepting only ML-DSA signatures (`pqcert`, which needs OpenSSL 3.5+; GitHub's `ubuntu-latest` has it). It records:
  - the leaf key type/size and whether RSA appears anywhere in the served chain
  - whether static-RSA key exchange is accepted (no forward secrecy, so recorded traffic is exposed if the key is factored)
  - each distinct RSA leaf key (SPKI SHA-256) with first/last seen and cert `notBefore`, so a wave of re-keying shows up
  - whether the host serves a fully post-quantum chain (ML-DSA/SLH-DSA keys and signatures throughout) to a client that asks for one (`pqCert`, only written to history once a host has one)
- It also sends one TLS 1.3 ClientHello of its own, offering only the hybrid post-quantum groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), and records which one the server picks (`pqKex`), or `false` if it refuses. OpenSSL only supports these groups from 3.5, so `probe.py` builds the hello itself in Python and works with any OpenSSL. It sends no key shares, so a server that supports a group has to name it in a HelloRetryRequest; no ML-KEM code is needed, and the handshake stops there.
- Statuses, worst first: RSA-2048 for everyone, RSA-2048 fallback, RSA > 2048, No RSA leaf, RSA-free, PQ-ready (RSA-free plus PQ key exchange) and Quantum safe (PQ-ready plus a fully post-quantum chain). The probe stores the RSA-based status; the page and feed derive the split ones (RSA-2048 for everyone, PQ-ready, Quantum safe) from the stored fields, so adding them didn't rewrite history. No browser-trusted CA issues post-quantum certificates yet, so no site can be Quantum safe today.
- An RSA cert counts towards the status whether it came to the RSA-only client or the static-RSA one: some sites (Netflix) refuse ECDHE-RSA but still serve RSA-2048 for static RSA key exchange.
- A host only counts as "refused" for a probe if TLS actually failed. DNS/connect errors or timeouts mark the whole run `unreachable`, which isn't recorded.
- `.github/workflows/probe.yml` runs it daily and commits `data/history.json`. History only gets a new entry when something changes, so it stays small. (The file still changes, and is committed, every run, because of the last-checked timestamps.)
- `feed.py` turns the history into `data/feed.xml`, an Atom feed with one entry per status change (and per site switching PQ key exchange on or off), so you can follow changes in a feed reader. The workflow rebuilds it after each probe.
- `index.html` is a static page that reads the JSON.
- `tests/` checks how `probe.py` reads `openssl s_client` and `openssl x509` output, using captured `s_client` output and raw server replies to the PQ hello in `tests/fixtures/` (regenerate with `python3 tests/make_fixtures.py`, which runs everything against localhost; the PQ-capable server is `tests/pq_server.go`, so that fixture needs Go 1.24+, and the ML-DSA certificates need Python's `cryptography` 47+). With OpenSSL 3.5+ the tests also do a real ML-DSA handshake against `openssl s_server`; elsewhere those are skipped. Run with `python3 -m unittest discover tests`; `.github/workflows/test.yml` runs them on pushes and PRs.

Add sites to `hosts.txt`. Run locally with `python3 probe.py` (or `python3 probe.py example.com` for a one-off check, which prints results without touching `data/`).

Caveats: results reflect what GitHub's runners see (CDNs may vary by region), and certificate presentation is about readiness — browsers accept any valid chain, so an RSA CA could still be used to forge certs for a site that has dropped RSA.
