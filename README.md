\# Threat Intelligence Aggregator



A command-line tool that queries open-source CTI feeds to enrich threat indicators — IP addresses, domains, URLs, and file hashes — and generates a structured HTML threat report.



\## Data Sources



| Source | Indicator Types | Auth |

|--------|----------------|------|

| AlienVault OTX | IP, Domain | API key (free) |

| AbuseIPDB | IP | API key (free) |

| URLhaus (abuse.ch) | URL, Hash | None |



\## Usage



```bash

\# Investigate an IP address

python main.py 185.220.101.45 --type ip



\# Investigate a domain

python main.py malware-domain.ru --type domain



\# Check a URL

python main.py http://malicious.site/payload.exe --type url



\# Check a file hash (SHA256)

python main.py a3f4b2c1d8e9... --type hash

```



Output is saved as an HTML report in `reports/` with a CLEAN / SUSPICIOUS / MALICIOUS verdict.



\## Setup



1\. Clone the repo and navigate into it

2\. Create a virtual environment: `python -m venv venv`

3\. Activate it: `venv\\Scripts\\activate` (Windows) or `source venv/bin/activate` (Mac/Linux)

4\. Install dependencies: `pip install -r requirements.txt`

5\. Create `.env` in the project root and add your API keys:

OTX_API_KEY=your_key_here
ABUSEIPDB_API_KEY=your_key_here

Free API keys:
- AlienVault OTX: https://otx.alienvault.com
- AbuseIPDB: https://www.abuseipdb.com

## Verdict Logic

| Verdict | Condition |
|---------|-----------|
| CLEAN | Zero sources flagged the indicator |
| SUSPICIOUS | Exactly one source flagged the indicator |
| MALICIOUS | Two or more sources flagged the indicator |

AbuseIPDB confidence threshold is set at 25/100. OTX flags any indicator with at least one threat pulse.

## Analyst Notes

This tool is designed for initial triage — not definitive attribution. A CLEAN verdict means no current open-source reporting, not confirmed safety. A MALICIOUS verdict warrants escalation and further investigation, not immediate blocking without context.

False positives exist, particularly for shared infrastructure (CDNs, cloud providers, Tor exits used for legitimate privacy). Cross-reference findings with asset context and organizational risk posture.

## Project Structure

threat-intel-aggregator/
├── intel/
│   ├── otx.py          AlienVault OTX API client
│   ├── abuseipdb.py    AbuseIPDB API client
│   └── urlhaus.py      URLhaus API client
├── report.py           HTML report generator
├── main.py             CLI entry point
├── requirements.txt
└── README.md

## Author

[Shankar Bettadapura](https://www.linkedin.com/in/shankar-bettadapura) | [Substack](https://shankarbettadapura.substack.com)
