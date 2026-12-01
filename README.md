# RSA-2048 Watch

A tiny GitHub Pages site tracking which major sites still present RSA-2048 certificates, and when they stop.

- `probe.py` runs four TLS handshakes per host with `openssl s_client`: a default client, an RSA-only client, an ECDSA-only client (steered with `-sigalgs` and TLS 1.2 cipher lists), and a TLS 1.2 client offering only static-RSA key exchange. It records:
  - the leaf key type/size and whether RSA appears anywhere in the served chain
  - whether static-RSA key exchange is accepted (no forward secrecy, so recorded traffic is exposed if the key is factored)
  - each distinct RSA leaf key (SPKI SHA-256) with first/last seen and cert `notBefore`, so a wave of re-keying shows up
- A host only counts as "refused" for a probe if TLS actually failed. DNS/connect errors or timeouts mark the whole run `unreachable`, which isn't recorded.
- `.github/workflows/probe.yml` runs it daily and commits `data/history.json`. History only gets a new entry when something changes, so it stays small. (The file still changes, and is committed, every run, because of the last-checked timestamps.)
- `index.html` is a static page that reads the JSON. Each run also writes the current host list as `watching`; hosts removed from `hosts.txt` stay in the history but show as "retired" and drop out of the summary counts.

Add sites to `hosts.txt`. Run locally with `python3 probe.py` (or `python3 probe.py example.com` for a one-off check, which prints results without touching `data/`).

Caveats: results reflect what GitHub's runners see (CDNs may vary by region), and certificate presentation is about readiness — browsers accept any valid chain, so an RSA CA could still be used to forge certs for a site that has dropped RSA.
