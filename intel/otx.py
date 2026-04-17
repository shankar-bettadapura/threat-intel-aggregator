import requests
r = requests.get("https://otx.alienvault.com/api/v1/indicators/IPv4/8.8.8.8/general", 
                 headers={"X-OTX-API-KEY": "your_key_here"}, timeout=25)
print(r.status_code)

OTX_BASE = "https://otx.alienvault.com/api/v1"


def query_ip(ip: str, api_key: str) -> dict:
    """Query OTX for information about an IP address."""
    headers = {"X-OTX-API-KEY": api_key}
    url = f"{OTX_BASE}/indicators/IPv4/{ip}/general"
    try:
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()
        data = response.json()
        pulse_count = data.get("pulse_info", {}).get("count", 0)
        return {
            "source": "AlienVault OTX",
            "indicator": ip,
            "pulse_count": pulse_count,
            "reputation": data.get("reputation", 0),
            "country": data.get("country_name", "Unknown"),
            "asn": data.get("asn", "Unknown"),
            "malicious": pulse_count > 0
        }
    except Exception as e:
        return {"source": "AlienVault OTX", "indicator": ip, "error": str(e), "malicious": False}


def query_domain(domain: str, api_key: str) -> dict:
    """Query OTX for information about a domain."""
    headers = {"X-OTX-API-KEY": api_key}
    url = f"{OTX_BASE}/indicators/domain/{domain}/general"
    try:
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()
        data = response.json()
        pulse_count = data.get("pulse_info", {}).get("count", 0)
        return {
            "source": "AlienVault OTX",
            "indicator": domain,
            "pulse_count": pulse_count,
            "alexa_rank": data.get("alexa", "N/A"),
            "malicious": pulse_count > 0
        }
    except Exception as e:
        return {"source": "AlienVault OTX", "indicator": domain, "error": str(e), "malicious": False}