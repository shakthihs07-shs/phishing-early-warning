"""Try the detector on known phishing names and on popular legitimate websites (lists/)."""
import collections
import json
import random
import zipfile

import detect


def main():
    rules = detect.suffixes()
    certpl = [r["DomainAddress"] for r in json.load(open("lists/certpl.json", encoding="utf-8")) if r["InsertDate"] >= "2026-01-01"]
    army = [l.strip() for l in open("lists/army.txt", encoding="utf-8") if l.strip() and l[0] != "#"]
    popular = [l.split(",")[1] for l in zipfile.ZipFile("lists/tranco.zip").read("top-1m.csv").decode().splitlines()]
    for title, hosts in (("CERT.PL 2026", certpl), ("Phishing Army", army), ("Tranco top 1M (legitimate)", popular)):
        found = [(h, *detect.check(h, rules)) for h in hosts]
        levels = collections.Counter(f[1] for f in found)
        print(f"{title}: {len(hosts)} names, HIGH {levels['HIGH']}, REVIEW {levels['REVIEW']}")
        print("   brands", collections.Counter(f[2] for f in found if f[1] == "HIGH").most_common(12))
        random.seed(1)
        for level in ("HIGH", "REVIEW"):
            some = [f for f in found if f[1] == level]
            for f in random.sample(some, min(14 if "Tranco" in title else 5, len(some))):
                print("   ", level, f[0][:70], "|", "; ".join(f[3])[:90])


if __name__ == "__main__":
    main()
