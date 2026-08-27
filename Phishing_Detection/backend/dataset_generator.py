import os
import random
import csv

# Ensure the models/output directory exists
os.makedirs(os.path.dirname(__file__) + "/models", exist_ok=True)

# 1. EMAIL DATASET GENERATOR
def generate_email_dataset():
    # Common phishing components
    subjects_phishing = [
        "Urgent: Verify your account immediately",
        "Suspicious login attempt detected",
        "Action Required: Account suspension notice",
        "Your invoice is ready for payment",
        "Security Alert: Password change requested",
        "Unauthorized access to your banking portal",
        "Confirm your personal details",
        "Immediate action needed for your tax refund",
        "Update your billing information",
        "You have won a cash prize! Claim now",
        "Important notice regarding your credit card"
    ]
    
    bodies_phishing = [
        "Dear customer, we detected an unauthorized login attempt from a new device. Please click the link to verify your identity: {link}. Failure to do so within 24 hours will result in account suspension.",
        "Your account has been temporarily locked due to multiple failed login attempts. To restore access immediately, please visit our secure portal: {link} and enter your credentials.",
        "Please find attached your invoice for this month. Kindly review the details and pay by clicking here: {link} to avoid late fees.",
        "We are updating our security protocols. All users are required to confirm their security questions and passwords. Please update your details here: {link}.",
        "Congratulations! Your email address has been selected as the winner of {amount}. To claim your funds, please fill out the form at: {link} immediately. Do not share this email.",
        "Dear user, your subscription has expired. Your credit card on file was declined. To update your billing details and avoid service interruption, go to: {link}.",
        "We noticed unusual activity on your debit card. We have blocked your card as a precaution. To unblock it, verify your identity: {link} now.",
        "Your federal tax refund of {amount} is ready to be processed. Please click on the link below to submit your bank details: {link} and complete the verification form."
    ]

    links_phishing = [
        "http://verify-bank-security-login.com",
        "http://secure-update-paypal.net",
        "http://login-microsoft-office365-verify.info",
        "http://unauthorized-activity-chase-alert.org",
        "http://netflix-billing-renew.com",
        "http://secure-account-management-portal.net/login",
        "http://refund-irs-portal.gov.tax-verify.com"
    ]

    # Safe email components
    subjects_safe = [
        "Project status update - Weekly Sync",
        "Receipt for your recent purchase",
        "Welcome to the team!",
        "Meeting reschedule: Tuesday at 10 AM",
        "Your newsletter subscription confirmation",
        "Draft proposals for the Q3 plan",
        "Happy Birthday from all of us!",
        "Thanks for contacting customer support",
        "Here is the document you requested",
        "Important updates to our privacy policy",
        "Your package has been shipped"
    ]

    bodies_safe = [
        "Hi Team, here is the summary of our weekly progress. We've completed the UI prototype and are moving to the backend integration. Let me know if you have any feedback. Best, {name}.",
        "Thank you for your order! Your payment of {amount} was successful. You can download your invoice in your account dashboard under 'Orders'. If you have questions, reply to this email.",
        "Hi {name}, I hope you are doing well. Just wanted to follow up on our discussion yesterday. Let me know if you are free for a quick call tomorrow afternoon. Cheers!",
        "Hi, thanks for subscribing to our monthly tech roundup. In this issue, we discuss the latest in AI, cloud computing, and cybersecurity. Read the full blog on our website: {link}.",
        "Hi {name}, your package with tracking number {tracking} has been shipped today. You can track the progress of your shipment here: {link}. It should arrive in 3-5 business days.",
        "Hello, as part of our annual compliance review, we've updated our terms of service and privacy policy. No action is required from your side. You can read the changes on our policy page: {link}.",
        "Hey, can you please review the attached slides before the client meeting? I want to make sure we didn't miss anything. Let me know what you think. Thanks, {name}."
    ]

    links_safe = [
        "https://github.com/project/issues",
        "https://amazon.com/orders",
        "https://wikipedia.org/wiki/Main_Page",
        "https://docs.google.com/document",
        "https://medium.com/tech-insights",
        "https://zoom.us/j/9827492",
        "https://linkedin.com/in/username"
    ]

    names = ["Alice", "Bob", "Charlie", "David", "Emma", "Frank", "Grace", "Henry"]
    amounts = ["$1,250.00", "$45.99", "$350.00", "$4,999.00", "$99.00"]
    trackings = ["TRK19284092", "USPS983749", "FEDEX092384"]

    dataset = []

    # Generate Phishing Emails (Label = 1)
    for _ in range(1200):
        subj = random.choice(subjects_phishing)
        body_template = random.choice(bodies_phishing)
        body = body_template.format(
            link=random.choice(links_phishing),
            amount=random.choice(amounts)
        )
        # Randomly prefix/suffix to create noise
        full_text = f"Subject: {subj}\n\n{body}"
        dataset.append((full_text, 1))

    # Generate Safe Emails (Label = 0)
    for _ in range(1200):
        subj = random.choice(subjects_safe)
        body_template = random.choice(bodies_safe)
        body = body_template.format(
            name=random.choice(names),
            amount=random.choice(amounts),
            tracking=random.choice(trackings),
            link=random.choice(links_safe)
        )
        full_text = f"Subject: {subj}\n\n{body}"
        dataset.append((full_text, 0))

    # Save to CSV
    csv_path = os.path.dirname(__file__) + "/models/email_dataset.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["text", "label"])
        writer.writerows(dataset)
    print(f"Generated {len(dataset)} email samples at {csv_path}")


# 2. URL DATASET GENERATOR
def generate_url_dataset():
    # Safe base domains and paths
    safe_domains = [
        "google.com", "github.com", "wikipedia.org", "youtube.com", "amazon.com",
        "linkedin.com", "microsoft.com", "apple.com", "stackoverflow.com", "reddit.com",
        "medium.com", "twitter.com", "netflix.com", "nytimes.com", "zoom.us",
        "dropbox.com", "spotify.com", "adobe.com", "cloudflare.com", "salesforce.com",
        "cnn.com", "bbc.co.uk", "github.io", "wordpress.com", "yahoo.com"
    ]
    
    safe_paths = [
        "", "/", "/search?q=python", "/wiki/Computer_security", "/watch?v=dQw4w9WgXcQ",
        "/feed", "/in/professional-profile", "/en-us/windows", "/questions/12345/how-to",
        "/r/programming", "/pricing", "/signin", "/download", "/blog/latest-news"
    ]

    # Phishing indicators
    phishing_keywords = [
        "login", "verify", "secure", "update", "account", "billing", "signin",
        "banking", "password", "reset", "support", "online", "free", "claim",
        "refund", "webscr", "confirm", "portal", "security-alert"
    ]
    
    lookalike_brands = [
        "paypa1", "paypal-security", "chase-bank", "bankofamerica-login", "micros0ft",
        "office365-verify", "netflix-update", "apple-support", "wellsfargosecure",
        "google-login", "steamcommunity-trade", "blockchain-wallet", "facebook-profile"
    ]

    tlds_phishing = [".xyz", ".top", ".club", ".info", ".support", ".secure", ".net", ".org", ".cc"]

    dataset = []

    # Generate Safe URLs (Label = 0)
    for _ in range(1500):
        domain = random.choice(safe_domains)
        path = random.choice(safe_paths)
        scheme = random.choice(["https://", "http://"]) # mostly https, but some http
        url = f"{scheme}{domain}{path}"
        dataset.append((url, 0))

    # Generate Phishing URLs (Label = 1)
    for _ in range(1500):
        scheme = random.choice(["http://", "https://"])
        pattern_type = random.randint(1, 4)
        
        if pattern_type == 1:
            # Lookalike domain typosquatting
            domain = random.choice(lookalike_brands)
            tld = random.choice(tlds_phishing)
            path = random.choice(["", "/", "/login", "/verify", "/account/update"])
            url = f"{scheme}{domain}{tld}{path}"
            
        elif pattern_type == 2:
            # IP address in URL
            ip = f"{random.randint(1, 255)}.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 255)}"
            path = f"/{random.choice(phishing_keywords)}/{random.choice(phishing_keywords)}"
            url = f"{scheme}{ip}{path}"
            
        elif pattern_type == 3:
            # Subdomain abuse with high length and many dots
            brand = random.choice(["paypal", "chase", "microsoft", "google", "apple"])
            subdomains = ".".join([random.choice(phishing_keywords) for _ in range(random.randint(2, 4))])
            base = f"{brand}-verification-service"
            tld = random.choice(tlds_phishing)
            url = f"{scheme}{subdomains}.{base}{tld}/index.html"
            
        else:
            # URL containing @ or excessive hyphens and symbols
            brand = random.choice(["netflix", "wellsfargo", "chase", "paypal"])
            domain = f"secure-{brand}-update"
            params = f"?email={random.choice(phishing_keywords)}@domain.com&token={random.randint(10000, 99999)}"
            url = f"{scheme}{domain}.net/login.php{params}"

        dataset.append((url, 1))

    # Save to CSV
    csv_path = os.path.dirname(__file__) + "/models/url_dataset.csv"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["url", "label"])
        writer.writerows(dataset)
    print(f"Generated {len(dataset)} URL samples at {csv_path}")


if __name__ == "__main__":
    generate_email_dataset()
    generate_url_dataset()
