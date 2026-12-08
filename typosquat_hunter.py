#!/usr/bin/env python3
"""Find newly registered domains that imitate your brand (typosquatting).

Generates look-alike names of your brand (omission, repetition, swap, keyboard-neighbour,
look-alike characters, other TLDs) and compares them with yesterday's (or a chosen day's)
newly registered domains from WHOIS Data Center.

  export WDC_API_KEY=YOUR_API_KEY
  python3 typosquat_hunter.py --brand example.com --days 7
"""
import argparse, csv, datetime as dt, difflib, io, os, sys, urllib.parse, urllib.request, zipfile

_opener = urllib.request.build_opener()
_opener.addheaders = [("User-Agent", "wdc-typosquat-hunter/0.1")]
urllib.request.install_opener(_opener)

NRD = "https://api.whoisdatacenter.com/v4/download/nrd"
LOOK = {"o": "0", "l": "1", "i": "1", "e": "3", "a": "4", "s": "5", "m": "rn", "w": "vv", "d": "cl"}
KEYS = "qwertyuiop asdfghjkl zxcvbnm".split()
TLDS = ["com", "net", "org", "co", "io", "xyz", "top", "online", "site", "shop", "app", "info", "biz"]


def neighbours(c):
    for row in KEYS:
        i = row.find(c)
        if i >= 0:
            yield from (row[j] for j in (i - 1, i + 1) if 0 <= j < len(row))


def variants(label):
    out = set()
    for i in range(len(label)):
        out.add(label[:i] + label[i + 1:])                       # omission
        out.add(label[:i] + label[i] * 2 + label[i + 1:])         # repetition
        for n in neighbours(label[i]):                            # keyboard neighbour
            out.add(label[:i] + n + label[i + 1:])
        if label[i] in LOOK:                                      # look-alike character
            out.add(label[:i] + LOOK[label[i]] + label[i + 1:])
        if i < len(label) - 1:                                    # swap
            out.add(label[:i] + label[i + 1] + label[i] + label[i + 2:])
    out.add(label + "-login"); out.add(label + "-secure"); out.add("secure-" + label); out.add(label + "-support")
    out.discard(label)
    return {v for v in out if v}


def fetch(api_key, day):
    url = NRD + "?" + urllib.parse.urlencode({"apiKey": api_key, "date": day})
    with urllib.request.urlopen(url, timeout=120) as r:
        blob = r.read()
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        for name in z.namelist():
            with z.open(name) as f:
                yield from csv.DictReader(io.TextIOWrapper(f, encoding="utf-8", errors="replace"))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--brand", required=True, help="your domain, e.g. example.com")
    p.add_argument("--api-key", default=os.environ.get("WDC_API_KEY"))
    p.add_argument("--days", type=int, default=1, help="past days to check (default 1)")
    p.add_argument("--threshold", type=float, default=0.85, help="name similarity 0-1 for fuzzy hits")
    p.add_argument("--out", help="write hits to this CSV file")
    a = p.parse_args()
    if not a.api_key:
        sys.exit("Set --api-key or WDC_API_KEY")
    label = a.brand.lower().split(".")[0]
    names = variants(label)
    today = dt.datetime.now(dt.timezone.utc).date()
    hits = []
    for i in range(1, a.days + 1):
        day = (today - dt.timedelta(days=i)).isoformat()
        try:
            rows = list(fetch(a.api_key, day))
        except Exception as e:
            print(f"{day}: skipped ({e})", file=sys.stderr)
            continue
        print(f"{day}: checking {len(rows)} new domains")
        for r in rows:
            dom = (r.get("domain_name") or "").lower()
            if not dom or dom == a.brand.lower():
                continue
            l = dom.split(".")[0]
            if l == label:
                why, score = "same name, other TLD", 1.0
            elif l in names:
                why, score = "generated look-alike", 1.0
            else:
                score = difflib.SequenceMatcher(None, label, l).ratio()
                if score < a.threshold or abs(len(l) - len(label)) > 3:
                    continue
                why = "similar name"
            hits.append([day, dom, why, round(score, 2), r.get("create_date", ""), r.get("domain_registrar_name", ""), r.get("registrant_country", "")])
    hits.sort(key=lambda h: -h[3])
    for h in hits:
        print(" | ".join(str(x) for x in h))
    print(f"{len(hits)} suspicious domains for {a.brand}")
    if a.out:
        with open(a.out, "w", newline="") as f:
            w = csv.writer(f); w.writerow(["day", "domain", "reason", "score", "create_date", "registrar", "country"]); w.writerows(hits)


if __name__ == "__main__":
    main()
