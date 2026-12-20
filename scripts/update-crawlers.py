"""Refresh only public operator ranges. No visitor metadata is requested or sent."""
import ipaddress
import json
from pathlib import Path
from datetime import date
from urllib.request import urlopen

sources = {
    **{name: f"https://openai.com/{name}.json"
       for name in ("gptbot", "searchbot", "chatgpt-user", "adsbot")},
    **{name: f"https://developers.google.com/static/crawling/ipranges/{name}.json"
       for name in ("common-crawlers", "special-crawlers", "user-triggered-fetchers-google", "user-triggered-agents")},
    "bingbot": "https://www.bing.com/toolbox/bingbot.json",
}
ranges = set()
for name, url in sources.items():
    with urlopen(url, timeout=20) as res:
        data = json.loads(res.read(2_000_000))
    if not data["prefixes"]:
        raise ValueError(name)
    for item in data["prefixes"]:
        prefix = ipaddress.ip_network(item.get("ipv4Prefix") or item["ipv6Prefix"])
        if prefix.prefixlen < (12 if prefix.version == 4 else 24):
            raise ValueError(name)
        ranges.add(prefix)
merged = [str(cidr) for ver in (4, 6) for cidr in
          ipaddress.collapse_addresses(p for p in ranges if p.version == ver)]
out = Path(__file__).resolve().parents[1] / "internal/site/crawlers.json"
out.write_text(json.dumps(dict(checked=str(date.today()), prefixes=merged), indent=2) + "\n")
print(len(merged), "merged ranges from", len(sources), "public lists")
