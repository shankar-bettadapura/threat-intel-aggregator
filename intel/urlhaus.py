import requests

URLHAUS_BASE = "https://urlhaus-api.abuse.ch/v1"


def query_url(url_to_check: str) -> dict:
    """Query URLhaus to check if a URL has been reported as malicious."""
    try:
        response = requests.post(
            f"{URLHAUS_BASE}/url/",
            data={"url": url_to_check},
            timeout=10
        )
        response.raise_for_status()
        data = response.json()
        query_status = data.get("query_status", "")
        return {
            "source": "URLhaus",
            "indicator": url_to_check,
            "query_status": query_status,
            "threat": data.get("threat", "unknown"),
            "url_status": data.get("url_status", "unknown"),
            "malicious": query_status == "is_listed"
        }
    except Exception as e:
        return {"source": "URLhaus", "indicator": url_to_check, "error": str(e), "malicious": False}


def query_hash(file_hash: str) -> dict:
    """Query URLhaus to check if a SHA256 file hash has been seen in malware distribution."""
    try:
        response = requests.post(
            f"{URLHAUS_BASE}/payload/",
            data={"sha256_hash": file_hash},
            timeout=10
        )
        response.raise_for_status()
        data = response.json()
        query_status = data.get("query_status", "")
        return {
            "source": "URLhaus",
            "indicator": file_hash,
            "query_status": query_status,
            "file_type": data.get("file_type", "unknown"),
            "signature": data.get("signature", "unknown"),
            "malicious": query_status == "ok"
        }
    except Exception as e:
        return {"source": "URLhaus", "indicator": file_hash, "error": str(e), "malicious": False}