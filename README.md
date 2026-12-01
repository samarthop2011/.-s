# idrach-hunter

Finds iDRAC7/iDRAC8 hosts vulnerable to **CVE-2018-1207** (unauthenticated RCE in Dell's `cgic`,
fixed in iDRAC7 2.30.30.30 / iDRAC8 2.40.40.40, CVSS 9.8, exploited in the wild).

## Why the output is trustworthy
Scraping gives candidates; verification gives the verdict. A host only reaches
`feed/confirmed.txt` when the tool has (a) reached its login page, (b) identified the model,
and (c) read a firmware version below the fixed build. Anything less is `likely`.

## Install
    python3.11 -m venv .venv && .venv/bin/pip install -r requirements.txt
    sudo systemctl enable --now tor        # or: tor --SocksPort 9050 --ControlPort 9051
    .venv/bin/python -m idrach doctor

## Run
    .venv/bin/python -m idrach run                    # continuous
    .venv/bin/python -m idrach add 10.0.0.5 --verify  # single target
    .venv/bin/python -m idrach verify --limit 500     # re-check queue
    .venv/bin/python -m idrach export && cat data/feed/confirmed.csv
    .venv/bin/python -m idrach serve                  # dashboard :8787

## Status meanings
| status | meaning |
|---|---|
| confirmed | model read + firmware < fixed build. Feed-eligible. |
| likely | iDRAC7/8 fingerprint, firmware unreadable. Review manually. |
| patched | firmware at/above fixed build, or iDRAC9. |
| negative / dead | no iDRAC markers / no open port. |

## Notes
- `IH_PRIVATE=0` drops RFC1918 results (useful when you only want internet-facing).
- Onion endpoints rot: refresh `IH_ONION_SEARCH` / `IH_EXTRA_ONION` when a source stops yielding.
- Rapid7 Project Sonar bulk HTTP studies (`opendata.rapid7.com/sonar.http/`) are the best
  keyless source for volume; grep a recent `.csv.gz` for `idrac` and pipe with `idrach add --file`.
- Everything is keyless: Shodan HTML, DuckDuckGo HTML, grep.app, InternetDB, Telegram previews,
  Pastebin archive, ransomware leak index. No accounts, no API keys.
- Only probe hosts you're authorised to touch; the fingerprinting stage is read-only.
