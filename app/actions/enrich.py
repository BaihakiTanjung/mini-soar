import httpx
from app.config import settings

async def enrich_ip(ip: str, **_):
    if not ip:
        return {"malicious": False, "error": "no ip"}
    vt_score, abuse_score, details = 0, 0, {}
    if settings.VIRUSTOTAL_API_KEY:
        try:
            r = httpx.get(
                f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
                headers={"x-apikey": settings.VIRUSTOTAL_API_KEY}, timeout=10)
            if r.status_code == 200:
                vt_score = r.json()["data"]["attributes"]["last_analysis_stats"].get("malicious", 0)
                details["vt_malicious"] = vt_score
        except Exception as e:
            details["vt_error"] = str(e)
    if settings.ABUSEIPDB_API_KEY:
        try:
            r = httpx.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={"Key": settings.ABUSEIPDB_API_KEY, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90}, timeout=10)
            if r.status_code == 200:
                abuse_score = r.json()["data"]["abuseConfidenceScore"]
                details["abuse_score"] = abuse_score
        except Exception as e:
            details["abuse_error"] = str(e)
    malicious = vt_score >= 2 or abuse_score >= 50
    return {"malicious": malicious, "vt_score": vt_score,
            "abuse_score": abuse_score, "details": details}
