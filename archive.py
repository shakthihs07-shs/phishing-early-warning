"""Save the names from the newest certificates, going back in time: python archive.py --hours 48

One file per 1,000 tiles (256,000 certificates, about 6 MB). Run it again to continue; finished files are kept.
"""
import argparse
import concurrent.futures
import gzip
import json
import pathlib
import time

import watch

OUT = pathlib.Path(__file__).parent / "private" / "tiles"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--hours", type=float, default=24)
    args = parser.parse_args()
    oldest = (time.time() - args.hours * 3600) * 1000
    started = time.time()
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for log, url in watch.LOGS.items():
            (OUT / log).mkdir(parents=True, exist_ok=True)
            block = watch.log_size(url) // watch.TILE // 1000 - 1  # newest complete block
            while block >= 0:
                target = OUT / log / f"{block}.gz"
                if not target.exists():
                    tiles = list(pool.map(lambda n: watch.get(url + "tile/names/" + watch.tile_path(n)), range(block * 1000, block * 1000 + 1000)))
                    part = target.with_suffix(".part")
                    part.write_bytes(gzip.compress(b"".join(t if t.endswith(b"\n") else t + b"\n" for t in tiles), 6))
                    part.rename(target)
                with gzip.open(target, "rt", encoding="utf-8") as lines:
                    stamp = json.loads(next(lines))["Timestamp"]
                print(f"{log} {block} back to {time.strftime('%d %b %H:%M', time.gmtime(stamp / 1000))} UTC, {time.time() - started:.0f} s", flush=True)
                if stamp < oldest:
                    break
                block -= 1


if __name__ == "__main__":
    main()
