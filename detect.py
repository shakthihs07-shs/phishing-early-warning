"""Decide from a host name alone whether it imitates a bank or parcel service. Nothing is visited."""
import json
import pathlib
import re
import unicodedata

HERE = pathlib.Path(__file__).parent
CONFIG = json.loads((HERE / "brands.json").read_text(encoding="utf-8"))
BRANDS = {b["name"]: b for b in CONFIG["brands"]}
BAIT = set(CONFIG["bait"])
LONG_BAIT = [w for w in BAIT if len(w) >= 5]
JOINED = [n for n, b in BRANDS.items() if b["joined"]]
OFFICIAL = {d for b in BRANDS.values() for d in b["official"]}
# letters from other alphabets that look like Latin ones
LOOKALIKE = str.maketrans("аеорсухіјѕԁһӏкмтвնɡοανıł", "aeopcyxijsdhlkmtbngoavil")
DIGITS = [str.maketrans("013457", "oleast"), str.maketrans("013457", "oieast")]
LETTERS = "abcdefghijklmnopqrstuvwxyz"


def one_edit(word):
    parts = [(word[:i], word[i:]) for i in range(len(word) + 1)]
    return ({a + b[1:] for a, b in parts if b} | {a + b[1] + b[0] + b[2:] for a, b in parts if len(b) > 1}
            | {a + c + b[1:] for a, b in parts if b for c in LETTERS} | {a + c + b for a, b in parts for c in LETTERS}) - {word}


TYPOS = {typo: name for name in JOINED if len(name) >= 7 for typo in one_edit(name)}


def readable(label):
    if label.startswith("xn--"):
        try:
            label = label[4:].encode("ascii").decode("punycode")
        except (UnicodeError, ValueError):
            return label
    label = label.replace("ä", "ae").replace("ö", "oe").replace("ü", "ue").replace("ß", "ss")
    label = "".join(c for c in unicodedata.normalize("NFKD", label) if not unicodedata.combining(c))
    return label.translate(LOOKALIKE)


def suffixes(path=HERE / "lists" / "public_suffix_list.dat"):
    lines = path.read_text(encoding="utf-8").splitlines()
    return {l.strip().encode("idna").decode() if not l.isascii() else l.strip() for l in lines if l.strip() and not l.startswith("//")}


def registered(host, rules):
    """The part somebody registered: shop.example.co.uk -> example.co.uk"""
    labels = host.split(".")
    for i in range(len(labels)):
        rest = ".".join(labels[i:])
        if "!" + rest in rules:
            return rest
        if rest in rules or "*." + ".".join(labels[i + 1:]) in rules and i + 1 < len(labels):
            return ".".join(labels[i - 1:]) if i else host
    return ".".join(labels[-2:])


def check(host, rules):
    """Returns (level, brand, reasons); level is HIGH, REVIEW or None."""
    host = host.lower().removeprefix("*.").rstrip(".")
    owner = registered(host, rules)
    if owner in OFFICIAL:
        return None, None, []
    suffix = owner.split(".", 1)[-1]
    name = host[: -len(suffix) - 1] if host.endswith("." + suffix) else host
    labels = [readable(l) for l in name.split(".")]
    words = [w for l in labels for w in re.split(r"[-_]", l) if w]
    brand, reasons, strong = None, [], False
    plain = "".join(l.replace("-", "") + "." for l in labels)
    for n in JOINED:
        if n in plain:
            brand = n
            reasons.append(f"contains {n}")
            if n not in name.replace("-", ""):
                reasons.append("letters from another alphabet")
                strong = True
            break
    if not brand:
        for w in words:
            for table in DIGITS:
                swapped = w.translate(table).replace("vv", "w").replace("rn", "m")
                hit = next((n for n in JOINED if n in swapped), None) if swapped != w else None
                if hit:
                    brand, strong = hit, True
                    reasons.append(f"{w} looks like {hit}")
                    break
            if not brand and w in TYPOS:
                brand = TYPOS[w]
                reasons.append(f"{w} is one letter away from {brand}")
            if brand:
                break
    if not brand:
        brand = next((w for w in words if w in BRANDS), None)
        if brand and (owner.split(".")[0] != brand):
            reasons.append(f"word {brand}")
    if not brand or not reasons:
        return None, None, []
    rest = [w.replace("versicherung", "") for w in words if w != brand]
    bait = sorted({w for w in rest if w in BAIT} | {b for w in rest for b in LONG_BAIT if b in w})
    if bait:
        reasons.append("bait: " + ", ".join(bait[:3]))
    copied = next((d for d in BRANDS[brand]["official"] if ("." + host).find("." + d + ".") >= 0 or (d.replace(".", "-") + "-") in host), None)
    if copied and owner.split(".")[0].replace("-", "") != brand:  # santander.com.ar is probably the bank itself
        reasons.append(f"copies the address {copied}")
        strong = True
    if strong or bait:
        return "HIGH", brand, reasons
    return ("REVIEW", brand, reasons) if BRANDS[brand]["joined"] else (None, None, [])
