const API_BASE = ""; // Relative URL since frontend is served by FastAPI

// Tab Navigation
function switchTab(tabName) {
    // Remove active class from all tabs
    document.querySelectorAll('.tab-content').forEach(el => el.classList.remove('active'));
    document.querySelectorAll('.nav-item').forEach(el => el.classList.remove('active'));
    
    // Add active class to selected tab
    document.getElementById(`tab-${tabName}`).classList.add('active');
    document.getElementById(`nav-btn-${tabName}`).classList.add('active');
    
    // Special action for Model Insights
    if (tabName === 'model') {
        fetchModelStats();
    }
}

// Collapsible headers section
function toggleAccordion(id) {
    const section = document.getElementById(id);
    const icon = document.getElementById(id.replace('section', 'icon'));
    
    section.classList.toggle('active');
    if (icon) {
        icon.classList.toggle('rotate');
    }
}

// Circular progress ring logic
function setProgressRing(ringId, percent, scoreId) {
    const circle = document.getElementById(ringId);
    if (!circle) return;
    
    const radius = circle.r.baseVal.value;
    const circumference = radius * 2 * Math.PI;
    
    circle.style.strokeDasharray = `${circumference} ${circumference}`;
    
    // Invert values because dashoffset = 0 means 100% full
    const offset = circumference - (percent / 100) * circumference;
    circle.style.strokeDashoffset = offset;
    
    const textScore = document.getElementById(scoreId);
    if (textScore) {
        textScore.textContent = ringId.includes('rep') ? Math.round(percent) : `${Math.round(percent)}%`;
    }
}

// Highlight Suspicious Keywords in text (back-to-front mapping)
function highlightText(text, keywords) {
    let highlighted = text;
    
    // Sort keywords from last index to first index (descending start) to avoid offset shifting
    const sortedKws = [...keywords].sort((a, b) => b.start - a.start);
    
    // Filter overlapping indices
    let lastStart = Infinity;
    const distinctKws = [];
    for (const kw of sortedKws) {
        if (kw.end <= lastStart) {
            distinctKws.push(kw);
            lastStart = kw.start;
        }
    }
    
    // Replace with HTML tags
    for (const kw of distinctKws) {
        // Map category names to css styles
        let catClass = "urgency";
        if (kw.category.includes("Financial")) catClass = "financial";
        if (kw.category.includes("Credentials")) catClass = "credentials";
        
        const prefix = highlighted.substring(0, kw.start);
        const middle = `<span class="phish-hl ${catClass}" data-tooltip="${kw.category}: '${kw.keyword}'">${highlighted.substring(kw.start, kw.end)}</span>`;
        const suffix = highlighted.substring(kw.end);
        highlighted = prefix + middle + suffix;
    }
    
    return highlighted;
}

// Badge UI updater
function updateThreatBadge(elementId, riskScore, isURL = false) {
    const badge = document.getElementById(elementId);
    if (!badge) return;
    
    badge.className = "badge"; // Reset classes
    
    // For URL risk, higher score is dangerous. For Reputation, higher score is safe!
    if (isURL) {
        if (riskScore >= 70) {
            badge.classList.add('danger');
            badge.textContent = "High Risk";
        } else if (riskScore >= 35) {
            badge.classList.add('suspicious');
            badge.textContent = "Suspicious";
        } else {
            badge.classList.add('safe');
            badge.textContent = "Safe";
        }
    } else {
        // Reputation score (0-100 where 100 is safe)
        if (riskScore >= 80) {
            badge.classList.add('safe');
            badge.textContent = "Trustworthy";
        } else if (riskScore >= 50) {
            badge.classList.add('suspicious');
            badge.textContent = "Suspicious";
        } else {
            badge.classList.add('danger');
            badge.textContent = "Untrusted";
        }
    }
}

// 1. EMAIL ANALYZER INTERACTION
async function analyzeEmail() {
    const text = document.getElementById('email-body').value;
    const headers = document.getElementById('email-headers').value;
    
    if (!text.trim()) {
        alert("Please enter the email text content.");
        return;
    }
    
    const btn = document.getElementById('btn-analyze-email');
    btn.disabled = true;
    btn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> Analyzing...`;
    
    try {
        const res = await fetch(`${API_BASE}/api/analyze/email`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text, headers: headers || null })
        });
        
        if (!res.ok) throw new Error(await res.text());
        const data = await res.json();
        
        // Hide placeholder, display results container
        document.getElementById('email-results-placeholder').classList.add('hidden');
        const resultsContainer = document.getElementById('email-results-container');
        resultsContainer.classList.remove('hidden');
        
        // Update Risk Rings & Scores
        setProgressRing('email-risk-ring', data.risk_score, 'email-risk-score');
        document.getElementById('email-ml-prob').textContent = `${(data.phishing_probability * 100).toFixed(1)}%`;
        document.getElementById('email-link-count').textContent = data.link_metrics.total_links;
        document.getElementById('email-header-alerts-count').textContent = data.header_alerts.length;
        
        updateThreatBadge('email-threat-badge', data.risk_score, true);
        
        // Format highlighted text body
        const highlightedDisplay = document.getElementById('highlighted-body-display');
        highlightedDisplay.innerHTML = highlightText(text, data.suspicious_keywords);
        
        // Header Alerts Panel
        const headerAlertsSection = document.getElementById('header-alerts-section');
        const headerAlertsList = document.getElementById('header-alerts-list');
        headerAlertsList.innerHTML = "";
        
        if (data.header_alerts.length > 0) {
            headerAlertsSection.classList.remove('hidden');
            data.header_alerts.forEach(alert => {
                const item = document.createElement('div');
                item.className = "alert-entry";
                item.innerHTML = `
                    <i class="fa-solid fa-triangle-exclamation alert-icon"></i>
                    <div class="alert-info">
                        <h4>${alert.type.toUpperCase().replace('_', ' ')}</h4>
                        <p>${alert.message}</p>
                    </div>
                `;
                headerAlertsList.appendChild(item);
            });
        } else {
            headerAlertsSection.classList.add('hidden');
        }
        
        // Links Extracted Panel
        const linksSection = document.getElementById('email-links-section');
        const linksList = document.getElementById('email-links-list');
        linksList.innerHTML = "";
        
        const allLinks = [];
        // Pull URLs out of text manually if none found by ML to show list
        const urlRegex = /https?:\/\/[^\s<>"]+|www\.[^\s<>"]+/g;
        const matches = text.match(urlRegex) || [];
        
        if (matches.length > 0) {
            linksSection.classList.remove('hidden');
            matches.forEach(link => {
                const isSuspicious = data.link_metrics.suspicious_links.includes(link);
                const isInsecure = link.startsWith("http://");
                
                const item = document.createElement('div');
                item.className = `link-entry ${isSuspicious ? 'suspicious' : ''}`;
                
                let badgeHTML = `<span class="link-badge secure">HTTPS</span>`;
                if (isInsecure) {
                    badgeHTML = `<span class="link-badge insecure">HTTP</span>`;
                }
                if (isSuspicious) {
                    badgeHTML += ` <span class="link-badge insecure">Suspicious</span>`;
                }
                
                item.innerHTML = `
                    <span class="link-text" title="${link}">${link}</span>
                    <div class="link-actions">
                        ${badgeHTML}
                    </div>
                `;
                linksList.appendChild(item);
            });
        } else {
            linksSection.classList.add('hidden');
        }
        
    } catch (e) {
        console.error(e);
        alert(`Analysis error: ${e.message}`);
    } finally {
        btn.disabled = false;
        btn.innerHTML = `<i class="fa-solid fa-magnifying-glass"></i> Analyze Email`;
    }
}

// 2. URL INSPECTOR INTERACTION
async function analyzeURL() {
    const url = document.getElementById('url-input').value;
    if (!url.trim()) {
        alert("Please enter a URL.");
        return;
    }
    
    const btn = document.getElementById('btn-analyze-url');
    btn.disabled = true;
    btn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> Inspecting...`;
    
    try {
        const res = await fetch(`${API_BASE}/api/analyze/url`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url })
        });
        
        if (!res.ok) throw new Error(await res.text());
        const data = await res.json();
        
        document.getElementById('url-results-placeholder').classList.add('hidden');
        const resultsContainer = document.getElementById('url-results-container');
        resultsContainer.classList.remove('hidden');
        
        // Update Risk Dials & Stats
        setProgressRing('url-risk-ring', data.blended_risk_score, 'url-risk-score');
        document.getElementById('url-hostname-val').textContent = data.hostname;
        document.getElementById('url-ml-prob').textContent = `${(data.lexical_analysis.phishing_probability * 100).toFixed(1)}%`;
        
        const scheme = data.lexical_analysis.parsed.scheme;
        const protocolEl = document.getElementById('url-protocol-val');
        protocolEl.textContent = scheme.toUpperCase();
        if (scheme === 'https') {
            protocolEl.style.color = "var(--safe)";
        } else {
            protocolEl.style.color = "var(--danger)";
        }
        
        updateThreatBadge('url-threat-badge', data.blended_risk_score, true);
        
        // Brand impersonation alerts
        const brandSection = document.getElementById('url-brand-alerts-section');
        const brandList = document.getElementById('url-brand-alerts-list');
        brandList.innerHTML = "";
        
        const alerts = data.lexical_analysis.brand_alerts;
        if (alerts.length > 0) {
            brandSection.classList.remove('hidden');
            alerts.forEach(alert => {
                const item = document.createElement('div');
                item.className = "alert-entry warning";
                item.innerHTML = `
                    <i class="fa-solid fa-shield-halved alert-icon"></i>
                    <div class="alert-info">
                        <h4>${alert.type.toUpperCase().replace('_', ' ')}</h4>
                        <p>${alert.message}</p>
                    </div>
                `;
                brandList.appendChild(item);
            });
        } else {
            brandSection.classList.add('hidden');
        }
        
        // Lexical features grid
        const feats = data.lexical_analysis.features;
        document.getElementById('feat-len').textContent = feats.url_length;
        document.getElementById('feat-host-len').textContent = feats.hostname_length;
        document.getElementById('feat-subdomains').textContent = feats.subdomain_count;
        document.getElementById('feat-dots').textContent = feats.dot_count;
        document.getElementById('feat-digits').textContent = `${(feats.digit_ratio * 100).toFixed(0)}%`;
        document.getElementById('feat-kws').textContent = feats.keyword_count;
        
    } catch (e) {
        console.error(e);
        alert(`URL inspection failed: ${e.message}`);
    } finally {
        btn.disabled = false;
        btn.innerHTML = `<i class="fa-solid fa-bolt"></i> Inspect URL`;
    }
}

// 3. REPUTATION CHECK INTERACTION
async function analyzeReputation() {
    const domain = document.getElementById('rep-input').value;
    if (!domain.trim()) {
        alert("Please enter a domain name.");
        return;
    }
    
    const btn = document.getElementById('btn-analyze-reputation');
    btn.disabled = true;
    btn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> Checking...`;
    
    try {
        // Query the URL analyzer endpoint using domain name to trigger dynamic resolver checks
        const res = await fetch(`${API_BASE}/api/analyze/url`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: domain })
        });
        
        if (!res.ok) throw new Error(await res.text());
        const data = await res.json();
        
        document.getElementById('rep-results-placeholder').classList.add('hidden');
        const resultsContainer = document.getElementById('rep-results-container');
        resultsContainer.classList.remove('hidden');
        
        const rep = data.reputation_analysis;
        
        // Progress ring showing reputation score (higher is safer)
        setProgressRing('rep-risk-ring', rep.score, 'rep-risk-score');
        
        document.getElementById('rep-ip-val').textContent = rep.details.ip || "DNS Failed";
        
        const sslValEl = document.getElementById('rep-ssl-status');
        if (rep.details.has_ssl) {
            sslValEl.textContent = `Valid (${rep.details.ssl_expiry_days} days left)`;
            sslValEl.style.color = "var(--safe)";
        } else {
            sslValEl.textContent = "Invalid / Insecure";
            sslValEl.style.color = "var(--danger)";
        }
        
        document.getElementById('rep-ssl-issuer').textContent = rep.details.ssl_issuer || "None";
        
        updateThreatBadge('rep-threat-badge', rep.score, false);
        
        // Build checklist factors
        const factorsList = document.getElementById('rep-factors-list');
        factorsList.innerHTML = "";
        
        rep.factors.forEach(factor => {
            const li = document.createElement('li');
            
            // Set positive/negative icons based on content
            let iconClass = "fa-regular fa-circle-check";
            if (factor.includes("failed") || factor.includes("No active") || factor.includes("blacklists")) {
                iconClass = "fa-regular fa-circle-xmark";
            } else if (factor.includes("expiring") || factor.includes("randomness") || factor.includes("long")) {
                iconClass = "fa-solid fa-triangle-exclamation";
            }
            
            li.innerHTML = `<i class="${iconClass}"></i> <span>${factor}</span>`;
            factorsList.appendChild(li);
        });
        
    } catch (e) {
        console.error(e);
        alert(`Reputation check failed: ${e.message}`);
    } finally {
        btn.disabled = false;
        btn.innerHTML = `<i class="fa-solid fa-search"></i> Inspect Reputation`;
    }
}

// 4. MODEL DETAILS AND STATISTICS
async function fetchModelStats() {
    try {
        const res = await fetch(`${API_BASE}/api/model/stats`);
        if (!res.ok) throw new Error("Could not fetch metrics");
        const data = await res.json();
        
        if (data.trained) {
            // Update email metrics
            document.getElementById('model-email-acc').textContent = `${(data.email_model.accuracy * 100).toFixed(1)}%`;
            document.getElementById('model-email-prec').textContent = `${(data.email_model.precision * 100).toFixed(1)}%`;
            document.getElementById('model-email-rec').textContent = `${(data.email_model.recall * 100).toFixed(1)}%`;
            
            // Update URL metrics
            document.getElementById('model-url-acc').textContent = `${(data.url_model.accuracy * 100).toFixed(1)}%`;
            document.getElementById('model-url-prec').textContent = `${(data.url_model.precision * 100).toFixed(1)}%`;
            document.getElementById('model-url-rec').textContent = `${(data.url_model.recall * 100).toFixed(1)}%`;
        }
    } catch (e) {
        console.error(e);
    }
}

async function retrainModels() {
    const btn = document.getElementById('btn-retrain');
    const log = document.getElementById('retrain-progress');
    
    btn.disabled = true;
    log.classList.remove('hidden');
    
    try {
        const res = await fetch(`${API_BASE}/api/model/retrain`, { method: 'POST' });
        if (!res.ok) throw new Error(await res.text());
        const data = await res.json();
        
        // Refresh metrics values
        if (data.success) {
            alert(data.message);
            fetchModelStats();
        }
    } catch (e) {
        console.error(e);
        alert(`Retraining pipeline failed: ${e.message}`);
    } finally {
        btn.disabled = false;
        log.classList.add('hidden');
    }
}

// Initialize
window.addEventListener('DOMContentLoaded', () => {
    // Pre-load metrics stats
    fetchModelStats();
});

// Sample templates database
const SAMPLES = {
    email: {
        phishing: "Subject: Action Required - Unauthorized Password Reset Attempt\n\nDear customer,\n\nWe detected a highly suspicious login attempt to your banking credentials from an unknown IP address in Russia. To prevent identity theft and secure your assets, we have placed a temporary block on your account.\n\nPlease visit our Security Verification Page at http://secure-verify-chase-portal.xyz/login immediately to authenticate your security details and lift the restriction. Failure to verify your profile within 12 hours will lead to permanent deletion of your card services.\n\nSincerely,\nSecurity Integrity Unit",
        safe: "Subject: Rescheduled Design Review Sync - Thursday morning\n\nHi Alice,\n\nI hope your week is going well. We need to shift our UI prototype checkin to Thursday at 10:00 AM UTC because of a conflict. Let me know if that timeframe works for you, or if we should find another slot.\n\nI have uploaded the latest drafts to our shared folder at https://github.com/project/issues for your preview.\n\nBest,\nBob"
    },
    url: {
        phishing: "http://secure-update-paypal-support.net/verification/login.php?user=alert",
        safe: "https://wikipedia.org/wiki/Phishing"
    },
    reputation: {
        phishing: "paypal-update-alert.xyz",
        safe: "github.com"
    }
};

function loadSample(type, category) {
    const val = SAMPLES[type][category];
    if (type === 'email') {
        document.getElementById('email-body').value = val;
        document.getElementById('email-headers').value = "";
    } else if (type === 'url') {
        document.getElementById('url-input').value = val;
    } else if (type === 'reputation') {
        document.getElementById('rep-input').value = val;
    }
}
