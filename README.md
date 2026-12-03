# RSA-2048 Watch

A tiny GitHub Pages site tracking which major sites still present RSA-2048 certificates, and when they stop.

- `probe.py` runs four TLS handshakes per host with `openssl s_client`: a default client, an RSA-only client, an ECDSA-only client (steered with `-sigalgs` and TLS 1.2 cipher lists), and a TLS 1.2 client offering only static-RSA key exchange. It records:
  - the leaf key type/size and whether RSA appears anywhere in the served chain
  - whether static-RSA key exchange is accepted (no forward secrecy, so recorded traffic is exposed if the key is factored)
  - each distinct RSA leaf key (SPKI SHA-256) with first/last seen and cert `notBefore`, so a wave of re-keying shows up
- A host only counts as "refused" for a probe if TLS actually failed. DNS/connect errors or timeouts mark the whole run `unreachable`, which isn't recorded.
- `.github/workflows/probe.yml` runs it daily and commits `data/history.json`. History only gets a new entry when something changes, so it stays small. (The file still changes, and is committed, every run, because of the last-checked timestamps.)
- `feed.py` turns the history into `data/feed.xml`, an Atom feed with one entry per status change, so you can follow changes in a feed reader. The workflow rebuilds it after each probe.
- `index.html` is a static page that reads the JSON.
- `tests/` checks how `probe.py` reads `openssl s_client` and `openssl x509` output, using captured `s_client` output in `tests/fixtures/` (regenerate with `python3 tests/make_fixtures.py`, which runs everything against localhost). Run with `python3 -m unittest discover tests`; `.github/workflows/test.yml` runs them on pushes and PRs.

Add sites to `hosts.txt`. Run locally with `python3 probe.py` (or `python3 probe.py example.com` for a one-off check, which prints results without touching `data/`).

Caveats: results reflect what GitHub's runners see (CDNs may vary by region), and certificate presentation is about readiness — browsers accept any valid chain, so an RSA CA could still be used to forge certs for a site that has dropped RSA.
