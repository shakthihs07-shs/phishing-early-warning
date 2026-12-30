# Phishing Early Warning

**Before a phishing site can show a padlock, it needs a certificate, and most certificates are listed in public logs within moments. How much warning does that give?**

This project shows how early a phishing site gives itself away. It compares three days of a public certificate log (71 million entries, 26 to 29 December 2026) with the times at which Poland's national CERT put domains on its phishing warning list. Only names were read. No suspicious website was ever visited.

## Result 1: the warning is there, but it is short

| Reported phishing domains | Certificate seen shortly before the report | Ordinary websites, same time window |
|---|---|---|
| 806, looking back 24 hours | **427 (53%)** | 6.9% |
| 425, looking back 48 hours | **255 (60%)** | 13.4% |

Of the 425 domains with 48 hours of data before the report:

- 55% had a certificate at least 1 hour earlier
- 22% at least 6 hours earlier
- 6% at least 24 hours earlier

Where a certificate was found, the median warning was **2.9 hours**.

## Result 2: looking for bank names finds almost nothing

The first idea was the usual one: search for names that imitate banks and parcel services. On Poland's 2026 list it gave a strong match for **2 of 129,521** names. The brand list is mostly German, so this is not a fair test for Poland, but it was also weak on an international list (21 of 146,978). Most names on these lists follow a campaign pattern (`word1-word67.cfd`) or are invented shop names.

## Result 3: a model helps a little, and is not good enough for a public alarm

The model learned from names reported before the test period. It then ranked 7.1 million names from about 12 hours of new certificates. 82 of those were reported later.

| Alarms | Later reported domains found | Share of alarms confirmed so far |
|---|---|---|
| 100 | 9 of 82 (11%) | 9% |
| 500 | 13 of 82 (16%) | 3% |
| 2,500 | 20 of 82 (24%) | 1% |

An unconfirmed alarm can be phishing that nobody has reported yet, or an innocent small shop. A name alone does not tell them apart, so **the alarms are not published**.

## Takeaways

Certificate logs are an early signal, not a verdict. A name alone is too little. A useful service would add a second signal, such as the age of the domain or many similar names appearing at once.

## Limits

- One country's list, three days between Christmas and New Year, one family of logs. Domains missing from this log may still have had a certificate elsewhere.
- The certificate shows when a site was being prepared, not when the first victim was reached.
- CERT Polska may itself use certificate logs to find sites. No public statement was found either way. If it does, part of the short warning time comes from that.
- Two false alarms of the name rules (insurance companies, a bank's foreign addresses) were corrected after they showed up in the test list. The numbers in result 2 are from before that change.
- Using certificate logs against phishing is not new: see [Scheitle et al. 2018](https://arxiv.org/abs/1809.08325), [Bijmans et al. 2021](https://www.usenix.org/system/files/sec21-bijmans.pdf) and [Drichel et al. 2021](https://arxiv.org/abs/2106.12343).

## How it works

| File | Job |
|---|---|
| `archive.py` | Saves the names from the newest certificates (6 KB per 256 certificates) |
| `leadtime.py` | Measures the time between certificate and report, with the control group |
| `detect.py`, `brands.json` | Name rules for 25 banks, payment, parcel and tax services |
| `model.py`, `stream_test.py` | The learning model and its test on later data |
| `watch.py` | Follows the log live |

Python 3.12 or newer, standard library only, no account or key.

```
mkdir lists
curl -Lo lists/public_suffix_list.dat https://publicsuffix.org/list/public_suffix_list.dat
curl -Lo lists/certpl.json https://hole.cert.pl/domains/v2/domains.json
curl -Lo lists/tranco.zip https://tranco-list.eu/top-1m.csv.zip
curl -Lo lists/army.txt https://phishing.army/download/phishing_army_blocklist.txt
python archive.py --hours 72      # about 2 hours and 1.5 GB
python leadtime.py
python stream_test.py 45
python evaluate.py
python -m unittest
```

Data: Let's Encrypt certificate logs, [CERT Polska warning list](https://cert.pl/en/warning-list/), [Phishing Army](https://phishing.army), [Tranco](https://tranco-list.eu), [Public Suffix List](https://publicsuffix.org).
