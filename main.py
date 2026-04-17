import os
import sys
import argparse
from dotenv import load_dotenv
from datetime import datetime
from intel import otx, abuseipdb, urlhaus
from report import generate_report

# Load API keys from .env file
load_dotenv()
OTX_KEY = os.getenv("OTX_API_KEY")
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_API_KEY")


def validate_keys(indicator_type: str):
    """Check required API keys are present before querying."""
    if indicator_type in ("ip", "domain") and not OTX_KEY:
        print("[ERROR] OTX_API_KEY is missing from your .env file.")
        sys.exit(1)
    if indicator_type == "ip" and not ABUSEIPDB_KEY:
        print("[ERROR] ABUSEIPDB_API_KEY is missing from your .env file.")
        sys.exit(1)


def run_query(indicator: str, indicator_type: str) -> list:
    """Query the appropriate threat feeds based on indicator type."""
    results = []

    if indicator_type == "ip":
        print("  [->] Querying AlienVault OTX...")
        results.append(otx.query_ip(indicator, OTX_KEY))
        print("  [->] Querying AbuseIPDB...")
        results.append(abuseipdb.query_ip(indicator, ABUSEIPDB_KEY))

    elif indicator_type == "domain":
        print("  [->] Querying AlienVault OTX...")
        results.append(otx.query_domain(indicator, OTX_KEY))

    elif indicator_type == "url":
        print("  [->] Querying URLhaus...")
        results.append(urlhaus.query_url(indicator))

    elif indicator_type == "hash":
        print("  [->] Querying URLhaus...")
        results.append(urlhaus.query_hash(indicator))

    return results


def save_report(indicator: str, indicator_type: str, results: list) -> str:
    """Generate and save the HTML report. Returns the file path."""
    os.makedirs("reports", exist_ok=True)
    html_content = generate_report(indicator, indicator_type, results)

    # Build a safe filename from the indicator
    safe_name = indicator.replace("/", "_").replace(":", "_").replace(".", "_")
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"reports/{safe_name}_{timestamp}.html"

    with open(filename, "w", encoding="utf-8") as f:
        f.write(html_content)

    return filename


def main():
    parser = argparse.ArgumentParser(
        description="Threat Intelligence Aggregator — query open-source CTI feeds",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py 185.220.101.45 --type ip
  python main.py malware-domain.ru --type domain
  python main.py http://malicious.site/payload.exe --type url
  python main.py a3f4b2c1d8e9... --type hash
        """
    )
    parser.add_argument("indicator", help="The IP, domain, URL, or file hash to investigate")
    parser.add_argument("--type", required=True, choices=["ip", "domain", "url", "hash"],
                        help="Type of indicator")
    args = parser.parse_args()

    print(f"\n[*] Threat Intelligence Query")
    print(f"    Indicator : {args.indicator}")
    print(f"    Type      : {args.type.upper()}")
    print(f"    Time      : {datetime.utcnow().strftime('%Y-%m-%d %H:%M UTC')}\n")

    validate_keys(args.type)
    results = run_query(args.indicator, args.type)

    # Print summary to terminal
    malicious_count = sum(1 for r in results if r.get("malicious", False))
    if malicious_count == 0:
        print("\n[VERDICT] CLEAN — no threat indicators found")
    elif malicious_count == 1:
        print("\n[VERDICT] SUSPICIOUS — one source flagged this indicator")
    else:
        print("\n[VERDICT] MALICIOUS — multiple sources confirmed threat activity")

    # Save HTML report
    report_path = save_report(args.indicator, args.type, results)
    print(f"[*] Report saved: {report_path}")
    print(f"    Open in browser: {os.path.abspath(report_path)}\n")


if __name__ == "__main__":
    main()