"""Train on reports made before the test period, then score every name of a later part of the real stream."""
import array
import concurrent.futures
import gzip
import heapq
import json
import pathlib
import random
import re
import sys

import detect
import leadtime
import model

HERE = pathlib.Path(__file__).parent
WEIGHTS = HERE / "private" / "weights.bin"
KEEP = 3000  # best names per file


def owners(path, rules, step=1):
    """registered name -> (first time, shortest host) in one file"""
    found = {}
    with gzip.open(path, "rt", encoding="utf-8") as lines:
        for number, line in enumerate(lines):
            if number % step:
                continue
            entry = json.loads(line)
            for host in entry.get("DNS", ()):
                host = host.lower().removeprefix("*.").removeprefix("www.")
                owner = detect.registered(host, rules)
                old = found.get(owner)
                if old is None or len(host) < len(old[1]):
                    found[owner] = (min(entry["Timestamp"], old[0]) if old else entry["Timestamp"], host)
    return found


def score_file(job):
    path, watched = job
    weights = array.array("d")
    weights.frombytes(WEIGHTS.read_bytes())
    found = owners(path, detect.suffixes())
    rows = [(model.score(weights, host, owner), owner, stamp) for owner, (stamp, host) in found.items()]
    return len(rows), heapq.nlargest(KEEP, rows), [r for r in rows if r[1] in watched], min(r[2] for r in rows)


def main():
    rules, first = detect.suffixes(), leadtime.reported(detect.suffixes())
    files = sorted((HERE / "private/tiles/sycamore2027h1").glob("*.gz"), key=lambda p: int(p.stem))
    test, learn = files[-int(sys.argv[1]):], files[:2]
    low = min(s for s, _ in owners(test[0], rules, 50).values())
    names = [r["DomainAddress"] for r in json.load(open(HERE / "lists/certpl.json", encoding="utf-8")) if r["InsertDate"] >= "2026-09-15"]
    bad = [(n, o) for n in names if first[o := detect.registered(n, rules)] < low]
    random.seed(1)
    bad = random.sample(bad, min(40000, len(bad)))
    good = [(h, o) for p in learn for o, (_, h) in owners(p, rules, 3).items() if o not in first]
    weights = model.train(good, bad)
    WEIGHTS.write_bytes(array.array("d", weights).tobytes())
    watched = {o for o, t in first.items() if t >= low}
    total, best, hit, starts = 0, {}, {}, []
    with concurrent.futures.ProcessPoolExecutor(6) as pool:
        for count, top, marked, start in pool.map(score_file, [(p, watched) for p in test]):
            total += count
            starts.append(start)
            for value, owner, stamp in top:
                best[owner] = (max(value, best.get(owner, (value, 0))[0]), min(stamp, best.get(owner, (0, stamp))[1]))
            for value, owner, stamp in marked:
                hit[owner] = (max(value, hit.get(owner, (value, 0))[0]), min(stamp, hit.get(owner, (0, stamp))[1]))
    early = {o: v for o, (v, s) in hit.items() if s < first[o]}
    print(f"trained on {len(good)} normal and {len(bad)} reported names; scored {total} names in {len(test)} files; "
          f"{len(early)} of them were reported later")
    ranked = sorted(((v, o) for o, (v, _) in best.items()), reverse=True)
    for alarms in (50, 100, 250, 500, 1000, 2500):
        floor = ranked[alarms - 1][0]
        caught = sum(v >= floor for v in early.values())
        print(f"{alarms:5} alarms: {caught} of {len(early)} later reported ({caught / max(1, len(early)):.0%}); at least {caught / alarms:.0%} of alarms confirmed so far")
    json.dump([(round(v, 2), o, best[o][1], o in first and first[o] >= low) for v, o in ranked[:3000]], open(HERE / "private/alarms.json", "w"))
    print("top 40:", [(o, "REPORTED" if o in watched else "") for _, o in ranked[:40]])


if __name__ == "__main__":
    main()
