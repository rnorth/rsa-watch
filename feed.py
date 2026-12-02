#!/usr/bin/env python3
"""Write data/feed.xml: an Atom feed of status changes, built from data/history.json.

One entry per change in a host's status, as the page shows it (so "rsa2048" is split
into "RSA-2048 for everyone" and "RSA-2048 fallback", like index.html does). A host's
first history entry is when we started watching it, not a change, so it gets no entry.
Changes that leave the status alone (an ECDSA probe flapping, rsaKex toggling) are left
out to keep the feed quiet.
"""
import json
import re
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent
DATA_FILE = ROOT / "data" / "history.json"
FEED_FILE = ROOT / "data" / "feed.xml"
SITE = "https://rnorth.github.io/rsa-watch/"
MAX_ENTRIES = 100

LABEL = {"rsa2048-all": "RSA-2048 for everyone", "rsa2048": "RSA-2048 fallback", "rsa-large": "RSA > 2048",
         "no-rsa-leaf": "No RSA leaf", "clean": "Clean"}


def shown(summary: dict) -> str:
    """Same split as index.html's shown(): rsa2048 where even the default client gets RSA-2048."""
    m = re.match(r"RSA-(\d+)", summary.get("default") or "")
    return "rsa2048-all" if summary["status"] == "rsa2048" and m and int(m.group(1)) <= 2048 else summary["status"]


def changes(data: dict) -> list:
    out = []
    for host, entry in data["hosts"].items():
        prev = None
        for h in entry.get("history", []):
            cur = shown(h["summary"])
            if prev is not None and cur != prev:
                out.append({"host": host, "since": h["since"], "from": prev, "to": cur, "summary": h["summary"]})
            prev = cur
    out.sort(key=lambda c: (c["since"], c["host"]), reverse=True)
    return out[:MAX_ENTRIES]


def atom_time(t: str) -> str:
    # history uses "2026-11-29T21:58Z"; Atom wants seconds.
    return t[:-1] + ":00Z" if re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\dZ", t) else t


def render(data: dict) -> str:
    entries = changes(data)
    # Only moves when there's a new change, so the file doesn't churn on every run.
    all_since = [h["since"] for e in data["hosts"].values() for h in e.get("history", [])]
    updated = entries[0]["since"] if entries else min(all_since, default="1970-01-01T00:00Z")
    items = []
    for c in entries:
        title = f'{c["host"]}: {LABEL.get(c["from"], c["from"])} → {LABEL.get(c["to"], c["to"])}'
        s = c["summary"]
        body = (f'default {s.get("default") or "refused"} · rsa {s.get("rsa") or "refused"} · '
                f'ecdsa {s.get("ecdsa") or "refused"}')
        items.append(f"""  <entry>
    <id>{escape(f'tag:rnorth.github.io,2026:rsa-watch/{c["host"]}/{c["since"]}')}</id>
    <title>{escape(title)}</title>
    <updated>{atom_time(c["since"])}</updated>
    <link href="{escape(SITE)}"/>
    <summary>{escape(body)}</summary>
  </entry>""")
    return f"""<?xml version="1.0" encoding="utf-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <id>{SITE}</id>
  <title>RSA-2048 Watch: status changes</title>
  <link href="{SITE}"/>
  <link rel="self" href="{SITE}data/feed.xml"/>
  <author><name>RSA-2048 Watch</name></author>
  <updated>{atom_time(updated)}</updated>
{chr(10).join(items)}
</feed>
"""


def main():
    FEED_FILE.write_text(render(json.loads(DATA_FILE.read_text())))


if __name__ == "__main__":
    main()
