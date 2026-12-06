# Typosquat Hunter

Catch look-alike domains of your brand the day they are registered, using the WHOIS Data Center **newly registered domains** feed.

## What it flags
- Same name on another TLD (`example.net`, `example.xyz`)
- Generated look-alikes: missing/doubled/swapped letters, keyboard neighbours, look-alike characters (`0` for `o`, `rn` for `m`), words like `-login`, `-secure`, `-support`
- Fuzzy matches by name similarity (default 0.85)

## Requirements
Python 3.8+ (standard library only) and a paid API key: https://app.whoisdatacenter.com/sign-up

## Run
```bash
export WDC_API_KEY=YOUR_API_KEY
python3 typosquat_hunter.py --brand example.com --days 7 --out hits.csv
```
Output columns: day, domain, reason, score, create_date, registrar, country.

## API used
`GET https://api.whoisdatacenter.com/v4/download/nrd?apiKey=YOUR_API_KEY&date=YYYY-MM-DD` (each day downloaded uses API credits).

To read the full WHOIS of a hit: `GET https://api.whoisdatacenter.com/v4/domain?apiKey=YOUR_API_KEY&domain=hit.example`

## Notes
A hit is a lead to investigate, not proof of abuse. Docs: https://whoisdatacenter.com/api-documentation/
