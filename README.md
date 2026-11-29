# RSA-2048 Watch

A tiny GitHub Pages site tracking which major sites still present RSA-2048 certificates, and when they stop.

- `probe.py` runs three TLS handshakes per host with `openssl s_client`: a default client, an RSA-only client and an ECDSA-only client (steered with `-sigalgs` and TLS 1.2 cipher lists). It records the leaf key type/size and whether RSA appears anywhere in the served chain.
- `.github/workflows/probe.yml` runs it daily and commits `data/history.json`. History only gets a new entry when something changes, so it stays small.
- `index.html` is a static page that reads the JSON.

Add sites to `hosts.txt`. Run locally with `python3 probe.py` (or `python3 probe.py example.com` for a one-off).

Caveats: results reflect what GitHub's runners see (CDNs may vary by region), and certificate presentation is about readiness — browsers accept any valid chain, so an RSA CA could still be used to forge certs for a site that has dropped RSA.
