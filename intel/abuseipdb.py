import requests

ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"


def query_ip(ip: str, api_key: str) -> dict:
    """Query AbuseIPDB for abuse reports on an IP address."""
    headers = {
        "Key": api_key,
        "Accept": "application/json"
    }
    params = {
        "ipAddress": ip,
        "maxAgeInDays": 90,
        "verbose": True
    }
    try:
        response = requests.get(
            f"{ABUSEIPDB_BASE}/check",
            headers=headers,
            params=params,
            timeout=10
        )
        response.raise_for_status()
        data = response.json().get("data", {})
        score = data.get("abuseConfidenceScore", 0)
        return {
            "source": "AbuseIPDB",
            "indicator": ip,
            "abuse_confidence_score": score,
            "total_reports": data.get("totalReports", 0),
            "last_reported": data.get("lastReportedAt", "Never"),
            "isp": data.get("isp", "Unknown"),
            "usage_type": data.get("usageType", "Unknown"),
            "malicious": score > 25
        }
    except Exception as e:
        return {"source": "AbuseIPDB", "indicator": ip, "error": str(e), "malicious": False}