"""How long before a phishing name was reported did its certificate appear? Uses private/tiles and lists/certpl.json."""
import collections
import concurrent.futures
import datetime
import gzip
import json
import pathlib
import random
import statistics
import zipfile

import detect

TILES = pathlib.Path(__file__).parent / "private" / "tiles"


def reported(rules):
    """registered name -> time of its first report, in milliseconds"""
    first = {}
    for r in json.load(open("lists/certpl.json", encoding="utf-8")):
        owner = detect.registered(r["DomainAddress"], rules)
        stamp = datetime.datetime.fromisoformat(r["InsertDate"]).timestamp() * 1000
        first[owner] = min(stamp, first.get(owner, stamp))
    return first


def first_seen(job):
    path, wanted = job
    found, low, high = {}, None, None
    with gzip.open(path, "rt", encoding="utf-8") as lines:
        for line in lines:
            entry = json.loads(line)
            stamp = entry["Timestamp"]
            low, high = min(low or stamp, stamp), max(high or stamp, stamp)
            for host in entry.get("DNS", ()):
                parts = host.lower().split(".")
                for i in range(max(0, len(parts) - 5), len(parts) - 1):
                    name = ".".join(parts[i:])
                    if name in wanted and stamp < found.get(name, stamp + 1):
                        found[name] = stamp
    return found, low, high


def main():
    rules = detect.suffixes()
    first = reported(rules)
    popular = [l.split(",")[1] for l in zipfile.ZipFile("lists/tranco.zip").read("top-1m.csv").decode().splitlines()]
    random.seed(1)
    control = {o for o in (detect.registered(h, rules) for h in random.sample(popular, 20000)) if o not in first}
    files = sorted(TILES.glob("*/*.gz"))
    recent = {o for o, t in first.items() if t > (datetime.datetime.now().timestamp() - 5 * 86400) * 1000}
    seen, low, high = {}, None, None
    with concurrent.futures.ProcessPoolExecutor(6) as pool:
        for found, a, b in pool.map(first_seen, [(f, recent | control) for f in files]):
            low, high = min(low or a, a), max(high or b, b)
            for name, stamp in found.items():
                seen[name] = min(stamp, seen.get(name, stamp))
    json.dump({"low": low, "high": high, "seen": seen, "reported": {o: first[o] for o in recent}}, open(TILES.parent / "leadtime.json", "w"))
    hours = (high - low) / 3.6e6
    print(f"{len(files)} files, {hours:.1f} hours of certificates")
    for back in (24, 48):  # only names whose last `back` hours before the report are fully covered
        group = [o for o in recent if low + back * 3.6e6 <= first[o] <= high]
        lead = sorted((first[o] - seen[o]) / 3.6e6 for o in group if o in seen)
        early = [x for x in lead if 0 < x <= back]
        print(f"reported with {back} h covered before: {len(group)}; certificate in the window: {len(lead)}; "
              f"in the {back} h before the report: {len(early)}; after it: {sum(x <= 0 for x in lead)}")
        if early:
            print("   hours of warning: median", round(statistics.median(early), 1), "| buckets",
                  sorted(collections.Counter("0-1" if x < 1 else "1-6" if x < 6 else "6-12" if x < 12 else "12-24" if x < 24 else "24+" for x in early).items()))
        times = [first[o] for o in group]  # the same clock times, given to ordinary websites
        chance = [0 < random.choice(times) - seen.get(o, 1e18) <= back * 3.6e6 for o in sorted(control)] if times else []
        if chance:
            print(f"   control: {sum(chance)} of {len(chance)} ordinary websites ({sum(chance) / len(chance):.1%}) had a certificate in the same window")


if __name__ == "__main__":
    main()
