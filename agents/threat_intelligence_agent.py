import requests, os, time, ipaddress
from dotenv import load_dotenv

# Ensure environment variables are loaded before reading keys
load_dotenv()

def is_public_ip(ip: str) -> bool:
    try:
        return not ipaddress.ip_address(ip).is_private
    except ValueError:
        return False

def vt_lookup(ip: str):
    vt_key = os.getenv("VT_API_KEY")
    if not vt_key:
        return {"vt_reputation": None}
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    r = requests.get(url, headers={"x-apikey": vt_key}, timeout=15)
    if r.status_code == 200:
        data = r.json().get("data", {}).get("attributes", {})
        return {"vt_reputation": data.get("reputation", 0)}
    return {"vt_reputation": None}

def abuse_lookup(ip: str):
    abuse_key = os.getenv("ABUSE_API_KEY")
    if not abuse_key:
        return {"abuse_confidence": None}
    url = "https://api.abuseipdb.com/api/v2/check"
    r = requests.get(url, params={"ipAddress": ip}, headers={"Key": abuse_key}, timeout=15)
    if r.status_code == 200:
        data = r.json().get("data", {})
        return {"abuse_confidence": data.get("abuseConfidenceScore", 0)}
    return {"abuse_confidence": None}

def enrich_alert(alert):
    try:
        ip = alert.get("src_ip")
        # Skip TI lookups for private/non-IP values
        if ip and is_public_ip(ip):
            ti = vt_lookup(ip)
            made_call = ti.get("vt_reputation") is not None
            ti.update(abuse_lookup(ip))
            alert.update(ti)
            # Respect rate limit only when calls were made
            if made_call:
                time.sleep(1)
        else:
            alert.setdefault("vt_reputation", None)
            alert.setdefault("abuse_confidence", None)
    except Exception as e:
        alert["error"] = str(e)
    return alert
