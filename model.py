"""Learn what reported phishing names look like. Logistic regression on pieces of the name, standard library only."""
import math
import random
import re
import zlib

SIZE = 1 << 20


def features(host, owner):
    """Numbers become 0, so that a campaign's next name still matches."""
    host = host.removeprefix("www.")
    suffix = owner.split(".", 1)[-1]
    name = host[: -len(suffix) - 1] if host.endswith("." + suffix) else host
    masked = "^" + re.sub(r"\d", "0", name) + "$"
    found = {f"{n}{masked[i:i + n]}" for n in (3, 4, 5) for i in range(len(masked) - n + 1)}
    found |= {"w" + w for w in re.split(r"[-_.]", masked.strip("^$")) if len(w) > 1}
    found |= {"s" + suffix, f"h{min(name.count('-'), 6)}", f"d{min(name.count('.'), 4)}", f"l{min(len(name) // 5, 8)}",
              f"n{min(sum(c.isdigit() for c in name), 8)}", "p" + re.sub(r"0+", "0", re.sub(r"[a-z]+", "a", masked))[:16]}
    return [zlib.crc32(f.encode()) % SIZE for f in found]


def train(good, bad, rounds=3, seed=1):
    """good and bad are lists of (host, owner)."""
    rows = [(features(*x), 0.0) for x in good] + [(features(*x), 1.0) for x in bad]
    weights, chance = [0.0] * SIZE, random.Random(seed)
    for turn in range(rounds):
        chance.shuffle(rows)
        rate = 0.5 / (turn + 1)
        for row, label in rows:
            scale = 1 / math.sqrt(len(row))
            total = sum(weights[i] for i in row) * scale
            step = rate * (label - 1 / (1 + math.exp(-max(-30, min(30, total))))) * scale
            for i in row:
                weights[i] += step
    return weights


def score(weights, host, owner):
    row = features(host, owner)
    return sum(weights[i] for i in row) / math.sqrt(len(row))
