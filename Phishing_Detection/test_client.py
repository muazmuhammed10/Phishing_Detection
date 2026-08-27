import requests
import json
import time

API_URL = "http://127.0.0.1:8000"

def test_system():
    print("=" * 60)
    print("      PHISHGUARD AI SYSTEM END-TO-END VERIFICATION      ")
    print("=" * 60)
    
    # 1. Test URL Endpoint
    print("\n[+] Testing URL Analyzer Endpoint...")
    urls_to_test = [
        "http://paypal-security-update.xyz/login",  # Phishing Typosquatting
        "https://google.com"                         # Safe Domain
    ]
    
    for url in urls_to_test:
        print(f"\n---> Inspecting URL: {url}")
        try:
            r = requests.post(f"{API_URL}/api/analyze/url", json={"url": url}, timeout=5)
            if r.status_code == 200:
                data = r.json()
                print(f"     Status: SUCCESS")
                print(f"     Hostname: {data['hostname']}")
                print(f"     Blended Risk Score: {data['blended_risk_score']}%")
                print(f"     Threat Level: {data['threat_level']}")
                print(f"     ML Phishing Probability: {data['lexical_analysis']['phishing_probability'] * 100:.1f}%")
                print(f"     DNS Resolves: {data['reputation_analysis']['details']['dns_resolves']}")
                print(f"     SSL Active: {data['reputation_analysis']['details']['has_ssl']}")
                if data['lexical_analysis']['brand_alerts']:
                    for alert in data['lexical_analysis']['brand_alerts']:
                        print(f"     [ALERT] {alert['message']}")
            else:
                print(f"     Status: FAILED (Code {r.status_code})")
        except Exception as e:
            print(f"     Status: ERROR ({e})")
            
    # 2. Test Email Endpoint
    print("\n" + "=" * 60)
    print("[+] Testing Email Analyzer Endpoint...")
    emails_to_test = [
        {
            "text": "Subject: URGENT: Chase Credit Card Blocked\n\nDear Chase Customer,\n\nWe detected a series of unauthorized transaction attempts on your account. For your safety, we have suspended your card services.\n\nYou must verify your credentials within 24 hours to lift the lock: http://verification-chase-portal.net/login. Failure to do so will result in permanent restriction.",
            "desc": "Urgent Bank Phishing Alert"
        },
        {
            "text": "Subject: Final Draft of Q3 Presentation slides\n\nHi Bob,\n\nI finished compiling the draft slides for the upcoming Q3 team review. I've uploaded the file to our workspace. Please take a look and send me your revisions.\n\nThanks,\nAlice",
            "desc": "Legitimate Business Communication"
        }
    ]
    
    for email in emails_to_test:
        print(f"\n---> Inspecting Email: {email['desc']}")
        try:
            r = requests.post(f"{API_URL}/api/analyze/email", json={"text": email["text"]}, timeout=5)
            if r.status_code == 200:
                data = r.json()
                print(f"     Status: SUCCESS")
                print(f"     Risk Score: {data['risk_score']}%")
                print(f"     Is Phishing (ML): {data['is_phishing_ml']}")
                print(f"     ML Probability: {data['phishing_probability'] * 100:.1f}%")
                print(f"     Extracted Links: {data['link_metrics']['total_links']}")
                
                kws = [kw["keyword"] for kw in data["suspicious_keywords"]]
                print(f"     Suspicious Keywords Found: {list(set(kws))}")
            else:
                print(f"     Status: FAILED (Code {r.status_code})")
        except Exception as e:
            print(f"     Status: ERROR ({e})")
            
    print("\n" + "=" * 60)
    print("                 VERIFICATION RUN COMPLETED             ")
    print("=" * 60)

if __name__ == "__main__":
    # Give server a half-second breather
    time.sleep(0.5)
    test_system()
