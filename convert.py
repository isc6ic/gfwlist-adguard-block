#!/usr/bin/env python3
"""Convert a plain domain list (e.g. GFWList2AGH dist/domain/blacklist_full.txt)
to AdGuard Home DNS *blocking* rules:  ||example.com^

Usage:
  python3 gfwlist2adguard-block.py --pure-gfwlist  # fetch upstream gfwlist only (recommended backstop)
  python3 gfwlist2adguard-block.py                 # fetch GFWList2AGH blacklist_full (much broader)
  python3 gfwlist2adguard-block.py --lite          # fetch blacklist_lite instead
  python3 gfwlist2adguard-block.py -i domains.txt -o rules.txt
  python3 gfwlist2adguard-block.py -i - < domains.txt

Exceptions (one domain per line) become @@||domain^ :
  python3 gfwlist2adguard-block.py --exceptions allow.txt

WARNING: a blocking rule makes AdGuard Home answer NXDOMAIN/0.0.0.0.
It does NOT send the site through your proxy. Only use this as a
fail-closed leak guard when proxied clients resolve remotely
(socks5h / HTTP proxy / fake-ip core hijacking DNS before AdGuard).
If AdGuard is the clients' only DNS, blocked sites simply break.
For "resolve via proxy / foreign DoH", use upstream routing instead:
  [/google.com/youtube.com/]127.0.0.1:1053   # proxy core DNS inbound
"""
import argparse
import base64
import re
import sys
import urllib.request

BASE = "https://raw.githubusercontent.com/hezhijie0327/GFWList2AGH/main/dist/domain/"
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9-]+\.)+[a-z]{2,}$")
# Second-level public suffixes that must never become ||co.uk^ style rules.
# GFWList2AGH "lite" = last two labels, so it emits co.uk / ac.uk / com.cn ...
SLD = {"co", "com", "net", "org", "ac", "edu", "gov", "or", "ne", "go", "mil", "sch"}


def clean(lines):
    out = set()
    for line in lines:
        d = line.strip().lower().rstrip(".")
        d = re.sub(r"^(\|\||@@\|\||\*\.)", "", d).rstrip("^")
        if not DOMAIN_RE.match(d):
            continue
        labels = d.split(".")
        if len(labels) == 2 and len(labels[1]) == 2 and labels[0] in SLD:
            continue  # public suffix, e.g. co.uk / com.cn / ac.uk
        out.add(d)
    return out


def parse_autoproxy(text):
    """Upstream gfwlist: base64 AutoProxy rules -> (block, exception) domains.
    Path/keyword/regex rules have no DNS equivalent and are dropped."""
    if "||" not in text:
        try:
            text = base64.b64decode(re.sub(r"\s", "", text)).decode("utf-8", "replace")
        except Exception:
            pass
    block, exc = [], []
    for line in text.splitlines():
        rule = line.strip().lower()
        if not rule or rule.startswith(("!", "[")) or (rule.startswith("/") and rule.endswith("/")):
            continue
        target = exc if rule.startswith("@@") else block
        rule = rule[2:] if rule.startswith("@@") else rule
        rule = re.sub(r"^(\|\||\||\*\.)", "", rule)
        rule = re.sub(r"^https?://", "", rule).lstrip(".")
        host = re.split(r"[/\^*:?#]", rule, maxsplit=1)[0]
        if "*" not in host:
            target.append(host)
    return clean(block), clean(exc)


def dedup_covered(domains):
    """||parent^ already covers subdomains; drop covered children."""
    kept = []
    for d in sorted(domains, key=lambda x: (x.count("."), x)):
        if any(d.endswith("." + k) for k in kept):
            continue
        kept.append(d)
    return sorted(kept)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("-i", "--input", help="domain list file, or - for stdin (default: fetch)")
    ap.add_argument("-o", "--output", default="gfwlist-adguard-block.txt")
    ap.add_argument("--lite", action="store_true", help="fetch blacklist_lite (broader, more false positives)")
    ap.add_argument("--pure-gfwlist", action="store_true",
                    help="fetch upstream gfwlist/gfwlist only, parse AutoProxy @@ exceptions")
    ap.add_argument("--exceptions", help="file of domains to allow: @@||domain^")
    args = ap.parse_args()

    if args.input == "-":
        text = sys.stdin.read()
    elif args.input:
        text = open(args.input, encoding="utf-8", errors="replace").read()
    elif args.pure_gfwlist:
        url = "https://raw.githubusercontent.com/gfwlist/gfwlist/master/gfwlist.txt"
        req = urllib.request.Request(url, headers={"User-Agent": "gfwlist2adguard-block"})
        text = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")
    else:
        url = BASE + ("blacklist_lite.txt" if args.lite else "blacklist_full.txt")
        req = urllib.request.Request(url, headers={"User-Agent": "gfwlist2adguard-block"})
        text = urllib.request.urlopen(req, timeout=30).read().decode("utf-8", "replace")

    if args.pure_gfwlist:
        block, exc = parse_autoproxy(text)
        domains = dedup_covered(block)
    else:
        raw = text.splitlines()
        exc = clean([ln[2:] for ln in raw if ln.strip().startswith("@@")])
        domains = dedup_covered(clean([ln for ln in raw if not ln.strip().startswith("@@")]))
    lines = ["! GFWList -> AdGuard Home blocking rules (||domain^)",
             "! Blocking != proxying: see script header before importing."]
    if args.exceptions:
        exc |= clean(open(args.exceptions, encoding="utf-8", errors="replace").read().splitlines())
    lines += [f"@@||{d}^" for d in sorted(exc)]
    lines += [f"||{d}^" for d in domains]

    if args.output == "-":
        print("\n".join(lines))
    else:
        open(args.output, "w", encoding="utf-8").write("\n".join(lines) + "\n")
        print(f"{len(domains)} rules -> {args.output}", file=sys.stderr)


if __name__ == "__main__":
    main()
