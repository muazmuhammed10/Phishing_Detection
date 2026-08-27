import os
import re
import joblib
from urllib.parse import urlparse

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODELS_DIR = os.path.join(BASE_DIR, "models")

SUSPICIOUS_KEYWORDS = [
    "login", "verify", "secure", "update", "account", "billing", "signin",
    "banking", "password", "reset", "support", "online", "free", "claim",
    "refund", "webscr", "confirm", "portal", "security"
]

OFFICIAL_DOMAINS = {
    "paypal": ["paypal.com", "paypal.me", "paypal-corp.com"],
    "google": ["google.com", "gmail.com", "googleblog.com", "youtube.com"],
    "microsoft": ["microsoft.com", "office.com", "live.com", "outlook.com", "sharepoint.com", "skype.com", "azure.com"],
    "apple": ["apple.com", "icloud.com", "itunes.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.ca", "aws.amazon.com"],
    "netflix": ["netflix.com"],
    "chase": ["chase.com"],
    "bankofamerica": ["bankofamerica.com"],
    "wellsfargo": ["wellsfargo.com"],
    "github": ["github.com", "github.io"],
    "facebook": ["facebook.com", "fb.com", "instagram.com"],
    "linkedin": ["linkedin.com"],
    "steam": ["steamcommunity.com", "steampowered.com"],
    "coinbase": ["coinbase.com"],
    "binance": ["binance.com"]
}

def levenshtein_distance(s1, s2):
    if len(s1) < len(s2):
        return levenshtein_distance(s2, s1)
    if len(s2) == 0:
        return len(s1)
    
    previous_row = range(len(s2) + 1)
    for i, c1 in enumerate(s1):
        current_row = [i + 1]
        for j, c2 in enumerate(s2):
            insertions = previous_row[j + 1] + 1
            deletions = current_row[j] + 1
            substitutions = previous_row[j] + (c1 != c2)
            current_row.append(min(insertions, deletions, substitutions))
        previous_row = current_row
        
    return previous_row[-1]

def extract_lexical_features(url):
    """
    Extracts lexical features from a URL.
    Returns a dict of features.
    """
    try:
        parsed = urlparse(url)
        hostname = parsed.netloc or ""
        path = parsed.path or ""
        query = parsed.query or ""
    except Exception:
        hostname = ""
        path = ""
        query = ""
        
    url_len = len(url)
    host_len = len(hostname)
    path_len = len(path)
    query_len = len(query)
    
    dot_count = url.count(".")
    hyphen_count = url.count("-")
    subdomain_count = max(0, hostname.count(".") - 1) if hostname else 0
    
    # Digit ratio
    digits = sum(c.isdigit() for c in url)
    digit_ratio = digits / url_len if url_len > 0 else 0.0
    
    # Presence flags
    has_at = 1 if "@" in url else 0
    
    # IP address presence check
    ip_pattern = r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$"
    clean_host = hostname.split(":")[0] if ":" in hostname else hostname
    is_ip = 1 if re.match(ip_pattern, clean_host) else 0
    
    # Count suspicious keywords in url
    kw_count = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in url.lower())
    
    # Symbol counts
    symbol_count = url.count("?") + url.count("=") + url.count("&") + url.count("_") + url.count("%")
    
    return {
        "url_length": url_len,
        "hostname_length": host_len,
        "path_length": path_len,
        "query_length": query_len,
        "dot_count": dot_count,
        "hyphen_count": hyphen_count,
        "subdomain_count": subdomain_count,
        "digit_ratio": digit_ratio,
        "has_at": has_at,
        "is_ip": is_ip,
        "keyword_count": kw_count,
        "symbol_count": symbol_count
    }

class URLAnalyzer:
    def __init__(self):
        self.model = None
        self.scaler = None
        self.load_model()
        
    def load_model(self):
        model_path = os.path.join(MODELS_DIR, "url_model.joblib")
        scaler_path = os.path.join(MODELS_DIR, "url_scaler.joblib")
        
        if os.path.exists(model_path) and os.path.exists(scaler_path):
            try:
                self.model = joblib.load(model_path)
                self.scaler = joblib.load(scaler_path)
            except Exception as e:
                print(f"Error loading URL model: {e}")
                
    def check_lookalike_and_hijacking(self, hostname):
        """
        Analyzes hostname to check for typosquatting / lookalikes and brand hijacking.
        """
        if not hostname:
            return []
            
        alerts = []
        hostname_lower = hostname.lower()
        
        # Clean hostname (remove port and subdomains, keep core + tld)
        clean_host = hostname_lower.split(":")[0]
        # remove www.
        if clean_host.startswith("www."):
            clean_host = clean_host[4:]
            
        parts = clean_host.split(".")
        if len(parts) >= 2:
            domain_core = parts[-2]
            tld = parts[-1]
            full_domain = f"{domain_core}.{tld}"
        else:
            domain_core = clean_host
            full_domain = clean_host
            
        # Check every registered brand
        for brand, official_hosts in OFFICIAL_DOMAINS.items():
            # Check 1: Brand Hijacking
            # (If the brand name is present in the domain core, but the domain is not official)
            if brand in domain_core:
                is_official = False
                for off_host in official_hosts:
                    if clean_host == off_host or clean_host.endswith("." + off_host):
                        is_official = True
                        break
                if not is_official:
                    alerts.append({
                        "type": "brand_hijacking",
                        "severity": "high",
                        "brand": brand,
                        "message": f"Brand Hijacking detected: Domain contains '{brand}' but is NOT an official domain of {brand.capitalize()}."
                    })
                    continue  # skip typosquatting check if hijacked
                    
            # Check 2: Typosquatting / Lookalike (Levenshtein Distance Check)
            # Break down the core domain into tokens by hyphens
            tokens = domain_core.split("-")
            for token in tokens:
                if not token:
                    continue
                # Skip if token is exactly the brand name (handled by hijacking check or is official)
                if token == brand:
                    continue
                    
                # If distance is small (1 or 2 edits), we flag it as a lookalike
                dist = levenshtein_distance(token, brand)
                if 1 <= dist <= 2 and len(token) >= len(brand) - 1:
                    alerts.append({
                        "type": "typosquatting",
                        "severity": "high",
                        "brand": brand,
                        "token": token,
                        "message": f"Typosquatting alert: Token '{token}' looks suspiciously similar to the brand '{brand.capitalize()}' (edit distance: {dist})."
                    })
                    
        return alerts

    def analyze(self, url):
        """
        Runs comprehensive analysis on a URL.
        """
        # Parse URL
        try:
            parsed = urlparse(url)
            hostname = parsed.netloc or ""
        except Exception:
            hostname = ""
            
        # 1. Lexical features
        features = extract_lexical_features(url)
        
        # 2. Lookalike domain check
        brand_alerts = self.check_lookalike_and_hijacking(hostname)
        
        # 3. Model predictions
        is_phishing_ml = False
        phishing_probability = 0.0
        
        if self.model and self.scaler:
            try:
                # Convert features dict to a 2D array in correct order
                feature_names = [
                    "url_length", "hostname_length", "path_length", "query_length",
                    "dot_count", "hyphen_count", "subdomain_count", "digit_ratio",
                    "has_at", "is_ip", "keyword_count", "symbol_count"
                ]
                feat_values = [features[name] for name in feature_names]
                scaled_features = self.scaler.transform([feat_values])
                prob = self.model.predict_proba(scaled_features)[0][1]
                phishing_probability = float(prob)
                is_phishing_ml = bool(prob > 0.5)
            except Exception as e:
                print(f"URL ML model inference error: {e}")
                
        # 4. Composite Risk Score (0-100)
        # Weigh ML prediction and domain heuristics
        ml_score = phishing_probability * 60  # Max 60 points from ML
        
        # Additional weights for brand alerts
        alert_score = 0
        for alert in brand_alerts:
            if alert["severity"] == "high":
                alert_score += 30
            else:
                alert_score += 15
        alert_score = min(alert_score, 40)  # Max 40 points
        
        # Add risk if using insecure protocol with suspicious domains
        protocol_score = 0
        if url.startswith("http://"):
            protocol_score = 10
            
        risk_score = min(100.0, ml_score + alert_score + protocol_score)
        
        return {
            "url": url,
            "parsed": {
                "scheme": parsed.scheme,
                "hostname": hostname,
                "path": parsed.path,
                "query": parsed.query
            },
            "features": features,
            "brand_alerts": brand_alerts,
            "phishing_probability": phishing_probability,
            "is_phishing_ml": is_phishing_ml,
            "risk_score": risk_score,
            "model_loaded": self.model is not None
        }
