"""Read new certificate names from a public Certificate Transparency log and keep the suspicious ones.

python watch.py --minutes 5     continues where the last run stopped (first run: the newest entries)
Only names are read (about 6 KB per 256 certificates). No website is ever visited.
Results go to private/, because a suspicion is not proof.
"""
import argparse
import collections
import concurrent.futures
import gzip
import json
import pathlib
import time
import urllib.error
import urllib.request

import detect

LOGS = {"sycamore2027h1": "https://mon.sycamore.ct.letsencrypt.org/2027h1/", "sycamore2027h2": "https://mon.sycamore.ct.letsencrypt.org/2027h2/"}
OUT = pathlib.Path(__file__).parent / "private"
TILE = 256


def get(url):
    for attempt in range(5):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": "ct-reader", "Accept-Encoding": "gzip"})
            with urllib.request.urlopen(request, timeout=20) as reply:
                data = reply.read()
            return gzip.decompress(data) if data[:2] == b"\x1f\x8b" else data
        except urllib.error.HTTPError as error:
            if error.code != 429 and error.code < 500:
                raise
        except OSError:
            pass
        time.sleep(2 ** attempt)
    raise OSError(f"no answer from {url}")


def tile_path(number):
    path = f"{number % 1000:03d}"
    while number := number // 1000:
        path = f"x{number % 1000:03d}/" + path
    return path


def log_size(url):
    return int(get(url + "checkpoint").decode().split("\n")[1])


def names(tile):
    """Yields (milliseconds, [host names]) for each certificate."""
    for line in tile.decode("utf-8").splitlines():
        entry = json.loads(line)
        yield entry["Timestamp"], {n.lower().removeprefix("*.") for n in entry.get("DNS", [])}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--minutes", type=float, default=5)
    parser.add_argument("--back", type=int, default=0, help="first run only: start this many tiles before the end")
    args = parser.parse_args()
    OUT.mkdir(exist_ok=True)
    state_file = OUT / "position.json"
    state = json.loads(state_file.read_text()) if state_file.exists() else {}
    rules, stop, seen, count = detect.suffixes(), time.time() + args.minutes * 60, set(), collections.Counter()
    first = last = None
    with concurrent.futures.ThreadPoolExecutor(8) as pool, open(OUT / "hits.jsonl", "a", encoding="utf-8") as hits:
        while time.time() < stop:
            moved = False
            for log, url in LOGS.items():
                end = log_size(url) // TILE
                start = state.get(log, max(0, end - args.back))
                batch = range(start, min(end, start + 64))
                for tile in pool.map(lambda n: get(url + "tile/names/" + tile_path(n)), batch):
                    for stamp, hosts in names(tile):
                        first, last = min(first or stamp, stamp), max(last or stamp, stamp)
                        count["certificates"] += 1
                        for host in hosts - seen:
                            count["names"] += 1
                            level, brand, reasons = detect.check(host, rules)
                            if level:
                                count[level] += 1
                                hits.write(json.dumps({"seen": stamp, "host": host, "owner": detect.registered(host, rules), "level": level,
                                                       "brand": brand, "reasons": reasons}, ensure_ascii=False) + "\n")
                        seen |= hosts
                hits.flush()
                state[log] = batch.stop
                state_file.write_text(json.dumps(state))
                moved = moved or len(batch) > 0
                if len(seen) > 3_000_000:  # shortcut: a renewed name can be reported twice, clean up when reporting
                    seen.clear()
            if not moved:
                time.sleep(5)
    run = {"from": first, "to": last, **count}
    with open(OUT / "runs.jsonl", "a") as runs:
        runs.write(json.dumps(run) + "\n")
    print(json.dumps(run), "| certificate time covered:", round(((last or 0) - (first or 0)) / 60000, 1), "minutes")


if __name__ == "__main__":
    main()
