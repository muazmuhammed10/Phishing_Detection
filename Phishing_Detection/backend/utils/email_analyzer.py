import os
import re
import joblib

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODELS_DIR = os.path.join(BASE_DIR, "models")

# Keyword categories for explainability
KEYWORD_CATEGORIES = {
    "Urgency / Fear": [
        "urgent", "immediate action", "act now", "suspended", "expire", "unauthorized", 
        "locked", "24 hours", "48 hours", "failure to", "block", "restrict", "termination"
    ],
    "Financial / Rewards": [
        "refund", "invoice", "bank transfer", "payment", "cash prize", "debit card", 
        "credit card", "tax refund", "wire transfer", "won", "millions", "inheritance"
    ],
    "Credentials / Verification": [
        "password", "credentials", "verify", "security questions", "log in", "login",
        "confirm details", "social security", "ssn", "update info", "validation", "sign in"
    ]
}

class EmailAnalyzer:
    def __init__(self):
        self.model = None
        self.vectorizer = None
        self.load_model()
        
    def load_model(self):
        model_path = os.path.join(MODELS_DIR, "email_model.joblib")
        vect_path = os.path.join(MODELS_DIR, "email_vectorizer.joblib")
        
        if os.path.exists(model_path) and os.path.exists(vect_path):
            try:
                self.model = joblib.load(model_path)
                self.vectorizer = joblib.load(vect_path)
            except Exception as e:
                print(f"Error loading email model: {e}")
                
    def analyze(self, text, headers=None):
        """
        Analyzes the email text and headers.
        Returns a dict of analysis metrics.
        """
        results = {
            "is_phishing_ml": False,
            "phishing_probability": 0.0,
            "suspicious_keywords": [],
            "header_alerts": [],
            "link_metrics": {
                "total_links": 0,
                "http_links": 0,
                "suspicious_links": []
            },
            "risk_score": 0.0,  # 0 to 100
            "model_loaded": self.model is not None
        }
        
        # 1. Run Machine Learning Model
        if self.model and self.vectorizer:
            try:
                features = self.vectorizer.transform([text])
                prob = self.model.predict_proba(features)[0][1] # Probability of phishing
                results["phishing_probability"] = float(prob)
                results["is_phishing_ml"] = bool(prob > 0.5)
            except Exception as e:
                print(f"Inference error: {e}")
        
        # 2. Suspicious Keyword Extraction (with offsets for highlighting)
        text_lower = text.lower()
        keyword_matches = []
        for category, keywords in KEYWORD_CATEGORIES.items():
            for kw in keywords:
                # Use regex to find whole words/phrases to reduce false positives
                pattern = r'\b' + re.escape(kw) + r'\b'
                for match in re.finditer(pattern, text_lower):
                    start, end = match.span()
                    keyword_matches.append({
                        "keyword": text[start:end],
                        "category": category,
                        "start": start,
                        "end": end
                    })
        
        results["suspicious_keywords"] = sorted(keyword_matches, key=lambda x: x["start"])
        
        # 3. Link Extraction & Safety Checks
        urls = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', text)
        results["link_metrics"]["total_links"] = len(urls)
        
        for url in urls:
            if url.startswith("http://"):
                results["link_metrics"]["http_links"] += 1
            # Simple check for keywords in URL
            if any(kw in url.lower() for kw in ["login", "verify", "secure", "update", "paypal", "chase", "bank"]):
                results["link_metrics"]["suspicious_links"].append(url)
                
        # 4. Header Verification (if headers dict/str is provided)
        if headers:
            self._analyze_headers(headers, results["header_alerts"])
            
        # 5. Composite Risk Score (0-100)
        # We blend ML prediction, keyword occurrences, insecure links, and header anomalies
        ml_weight = results["phishing_probability"] * 50  # Max 50 points from ML
        
        # Keywords weight
        unique_categories = len(set(k["category"] for k in results["suspicious_keywords"]))
        kw_weight = min(unique_categories * 15, 30)  # Max 30 points for different categories
        
        # Links weight
        link_weight = 0
        if results["link_metrics"]["http_links"] > 0:
            link_weight += 10
        if len(results["link_metrics"]["suspicious_links"]) > 0:
            link_weight += 10
        link_weight = min(link_weight, 15) # Max 15 points
        
        # Headers weight
        header_weight = min(len(results["header_alerts"]) * 10, 15)  # Max 15 points
        
        results["risk_score"] = min(100.0, ml_weight + kw_weight + link_weight + header_weight)
        
        return results

    def _analyze_headers(self, headers_data, alerts):
        """
        Simple parser to look for common header spoofing signs.
        headers_data can be a dict or a multiline string.
        """
        headers_dict = {}
        if isinstance(headers_data, str):
            # Parse simple raw headers
            lines = headers_data.split("\n")
            for line in lines:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers_dict[k.strip().lower()] = v.strip()
        elif isinstance(headers_data, dict):
            headers_dict = {k.lower(): v for k, v in headers_data.items()}
            
        if not headers_dict:
            return
            
        # Check 1: Display From vs. Actual Return-Path Mismatch
        from_val = headers_dict.get("from", "")
        return_path = headers_dict.get("return-path", "")
        sender_val = headers_dict.get("sender", "")
        
        from_email_match = re.search(r'[\w\.-]+@[\w\.-]+', from_val)
        return_path_match = re.search(r'[\w\.-]+@[\w\.-]+', return_path)
        sender_match = re.search(r'[\w\.-]+@[\w\.-]+', sender_val)
        
        if from_email_match:
            from_email = from_email_match.group(0).lower()
            from_domain = from_email.split("@")[-1]
            
            # Compare with Return-Path
            if return_path_match:
                rp_email = return_path_match.group(0).lower()
                rp_domain = rp_email.split("@")[-1]
                if from_domain != rp_domain:
                    alerts.append({
                        "type": "domain_mismatch",
                        "severity": "high",
                        "message": f"Sender domain mismatch: Email claims to be from '{from_domain}', but Return-Path points to '{rp_domain}'."
                    })
            
            # Compare with Sender
            if sender_match:
                sender_email = sender_match.group(0).lower()
                sender_domain = sender_email.split("@")[-1]
                if from_domain != sender_domain:
                    alerts.append({
                        "type": "sender_mismatch",
                        "severity": "medium",
                        "message": f"Sender header mismatch: From header is '{from_email}' but Sender header specifies '{sender_email}'."
                    })
                    
        # Check 2: SPF/DKIM failure indications
        auth_results = headers_dict.get("authentication-results", "").lower()
        received_spf = headers_dict.get("received-spf", "").lower()
        
        if "spf=fail" in auth_results or "spf=fail" in received_spf:
            alerts.append({
                "type": "spf_failed",
                "severity": "high",
                "message": "SPF validation failed: The sending server is not authorized to send mail for the claimed domain."
            })
        elif "dkim=fail" in auth_results:
            alerts.append({
                "type": "dkim_failed",
                "severity": "high",
                "message": "DKIM signature check failed: The email signature is invalid, suggesting tampering."
            })
        elif "dmarc=fail" in auth_results:
            alerts.append({
                "type": "dmarc_failed",
                "severity": "high",
                "message": "DMARC policy check failed: The email failed the domain alignment/authentication requirements."
            })
