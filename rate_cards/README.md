# Official Live Rate-Card Harvesters (`rate_cards/`)

This repository ships the compact, browser-ready lookup bundle (`rate_cards/data/browser_rate_card.json`, `182.7 KB` gzipped) and complete live HTTP provenance manifest (`rate_cards/data/provenance.json`, `46` official HTTP 200 endpoints).

Because the full SQLite database (`rate_cards/data/rate_cards.db`) contains **353,348 rows / 181,769 unique live SKUs (`718.48 MB`)** across AWS Bulk Price List, Microsoft Azure Retail Prices REST API, Cloudflare R2, FinOps FOCUS v1.0+, eCFR Title 49 Part 378, and USPS DMM 604/113, it exceeds GitHub's 100 MB file limit and is excluded from git.

## One-Command Live Reproduction

Rebuild the full immutable single-file SQLite database (`PRAGMA journal_mode=DELETE`) directly from live official public APIs (zero API keys, zero mocks, Python 3 stdlib + `sqlite3` + `curl`):

```bash
python3 rate_cards/harvesters/run_all.py
```

### Official Public Sources Harvested
1. **AWS Bulk Price List API**: `https://pricing.us-east-1.amazonaws.com/offers/v1.0/aws/index.json` (`AmazonEC2`, `AmazonRDS`, `AWSDataTransfer`, `AmazonElastiCache`, `AmazonS3`, `AmazonVPC`, `AmazonEFS`)
2. **Microsoft Azure Retail Prices REST API**: `https://prices.azure.com/api/retail/prices` (`Virtual Machines`, `Storage`, `SQL Database`, `Bandwidth`)
3. **Cloudflare R2 & Public Plans**: `https://www.cloudflare.com/plans/`, `https://developers.cloudflare.com/r2/pricing/`
4. **FinOps FOCUS v1.0+ Schema**: `https://focus.finops.org/` & `FinOps-Open-Cost-and-Usage-Spec/FOCUS_Spec` (CC BY 4.0)
5. **eCFR Title 49 Part 378**: `https://www.ecfr.gov/api/versioner/v1/titles.json` (180-day freight overcharge contestation rules)
6. **USPS Postal Explorer DMM**: `https://pe.usps.com/text/dmm300/604.htm` (`604.9.5.5` Priority Mail Express guarantee) & `113.htm` (DIM weight)
