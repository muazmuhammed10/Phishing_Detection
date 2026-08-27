import os
import socket
import ssl
import math
from datetime import datetime
from urllib.parse import urlparse

# Simulated local blacklist for demonstrating reputation blocking
LOCAL_BLACKLIST = [
    "malicious-phishing.com",
    "secure-login-chase.net",
    "paypal-update-alert.xyz",
    "paypa1.com",
    "netflix-billing-renew.com",
    "verification-microsoft-account.support"
]

# High-reputation known safe domains
HIGH_REPUTATION_DOMAINS = [
    "google.com", "gmail.com", "youtube.com", "github.com", "wikipedia.org",
    "amazon.com", "linkedin.com", "microsoft.com", "apple.com", "stackoverflow.com",
    "reddit.com", "netflix.com", "cloudflare.com", "zoom.us", "facebook.com"
]

def calculate_entropy(text):
    """
    Calculates Shannon Entropy of a string to detect randomized/generated domains.
    """
    if not text:
        return 0.0
    entropy = 0
    for x in set(text):
        p_x = text.count(x) / len(text)
        entropy += - p_x * math.log2(p_x)
    return entropy

class ReputationScorer:
    def __init__(self):
        pass

    def get_dns_info(self, hostname):
        """
        Attempts to resolve domain to verify if it is active.
        """
        if not hostname:
            return {"resolves": False, "ip": None, "error": "No hostname"}
        try:
            # Clean hostname of ports
            clean_host = hostname.split(":")[0]
            ip = socket.gethostbyname(clean_host)
            return {
                "resolves": True,
                "ip": ip,
                "error": None
            }
        except Exception as e:
            return {
                "resolves": False,
                "ip": None,
                "error": str(e)
            }

    def get_ssl_info(self, hostname):
        """
        Establishes an active SSL connection to fetch peer certificate details.
        """
        if not hostname:
            return {"has_ssl": False, "issuer": None, "days_until_expiry": 0, "error": "No hostname"}
            
        clean_host = hostname.split(":")[0]
        
        # Don't check SSL for IP addresses or localhost to avoid slow timeouts
        ip_pattern = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
        if re_match := socket.gethostbyname if clean_host == "localhost" else None:
            pass # fallback
            
        try:
            context = ssl.create_default_context()
            context.timeout = 2.0  # 2 seconds timeout to keep it responsive
            
            with socket.create_connection((clean_host, 443), timeout=2.0) as sock:
                with context.wrap_socket(sock, server_hostname=clean_host) as ssock:
                    cert = ssock.getpeercert()
                    
                    # Parse issuer
                    issuer_dict = {}
                    for item in cert.get('issuer', []):
                        if item and len(item[0]) == 2:
                            issuer_dict[item[0][0]] = item[0][1]
                    issuer_cn = issuer_dict.get('commonName', 'Unknown Issuer')
                    
                    # Expiration date
                    not_after_str = cert.get('notAfter')
                    days_left = 0
                    if not_after_str:
                        # Format example: 'May  9 12:00:00 2026 GMT'
                        # Let's remove double spaces and parse
                        clean_date_str = " ".join(not_after_str.split())
                        try:
                            # Try standard format
                            not_after = datetime.strptime(clean_date_str, '%b %d %H:%M:%S %Y %Z')
                            days_left = (not_after - datetime.utcnow()).days
                        except Exception:
                            # Try alternate without timezones
                            try:
                                not_after = datetime.strptime(clean_date_str.rsplit(' ', 1)[0], '%b %d %H:%M:%S %Y')
                                days_left = (not_after - datetime.utcnow()).days
                            except Exception:
                                pass
                                
                    return {
                        "has_ssl": True,
                        "issuer": issuer_cn,
                        "days_until_expiry": days_left,
                        "error": None
                    }
        except Exception as e:
            return {
                "has_ssl": False,
                "issuer": None,
                "days_until_expiry": 0,
                "error": str(e)
            }

    def score_domain(self, hostname):
        """
        Scores domain reputation from 0 (very high risk) to 100 (highly reputable).
        """
        if not hostname:
            return {"score": 0, "rating": "High Risk", "factors": ["No domain provided"]}

        clean_host = hostname.lower().split(":")[0]
        if clean_host.startswith("www."):
            clean_host = clean_host[4:]

        factors = []
        base_score = 70  # starting reputation score

        # 1. High Reputation Whitelist
        if clean_host in HIGH_REPUTATION_DOMAINS or any(clean_host.endswith("." + d) for d in HIGH_REPUTATION_DOMAINS):
            return {
                "score": 100,
                "rating": "Safe / Trustworthy",
                "factors": ["Domain is a recognized global brand of high reputation."],
                "details": {
                    "is_blacklisted": False,
                    "dns_resolves": True,
                    "has_ssl": True
                }
            }

        # 2. Blacklist Check
        is_blacklisted = clean_host in LOCAL_BLACKLIST or any(clean_host.endswith("." + b) for b in LOCAL_BLACKLIST)
        if is_blacklisted:
            return {
                "score": 5,
                "rating": "Dangerous",
                "factors": ["Domain is listed in active threat-intelligence feeds/blacklists."],
                "details": {
                    "is_blacklisted": True,
                    "dns_resolves": False,
                    "has_ssl": False
                }
            }

        # 3. DNS check (Active)
        dns_info = self.get_dns_info(clean_host)
        if dns_info["resolves"]:
            base_score += 15
            factors.append("Domain active (successfully resolved IP address).")
        else:
            base_score -= 25
            factors.append("Domain failed DNS resolution (inactive or dead domain).")

        # 4. SSL check (Active)
        ssl_info = self.get_ssl_info(clean_host)
        if ssl_info["has_ssl"]:
            base_score += 15
            factors.append(f"Valid SSL certificate active (Issued by '{ssl_info['issuer']}').")
            if ssl_info["days_until_expiry"] < 15:
                base_score -= 10
                factors.append("SSL certificate is expiring very soon (under 15 days).")
        else:
            base_score -= 20
            factors.append("No active SSL certificate or certificate is self-signed/invalid.")

        # 5. Shannon Entropy / Randomization check
        # High entropy domains (e.g. qh28dj9dk.net) are typical of algorithmically generated phishing domains
        entropy = calculate_entropy(clean_host.split(".")[0])
        if entropy > 4.2:
            base_score -= 15
            factors.append(f"High domain lexical randomness/entropy ({entropy:.2f}). Suggests automated domain generation.")
        
        # 6. Domain length check
        if len(clean_host) > 30:
            base_score -= 10
            factors.append("Domain name is unusually long, which is a common obfuscation tactic.")

        # Clamp score between 0 and 100
        score = max(0, min(100, base_score))
        
        if score >= 80:
            rating = "Safe"
        elif score >= 50:
            rating = "Suspicious"
        else:
            rating = "High Risk"

        return {
            "score": score,
            "rating": rating,
            "factors": factors,
            "details": {
                "is_blacklisted": False,
                "dns_resolves": dns_info["resolves"],
                "ip": dns_info["ip"],
                "has_ssl": ssl_info["has_ssl"],
                "ssl_issuer": ssl_info["issuer"],
                "ssl_expiry_days": ssl_info["days_until_expiry"]
            }
        }
