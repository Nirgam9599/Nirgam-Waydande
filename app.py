from flask import Flask, render_template, request
from urllib.parse import urlparse
import ipaddress
import re

app = Flask(__name__)

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
    "cutt.ly", "rb.gy", "shorturl.at", "ow.ly"
}
SUSPICIOUS_WORDS = {
    "login", "verify", "update", "secure", "account", "banking",
    "password", "wallet", "confirm", "signin", "payment", "free"
}

def analyze_url(raw_url):
    """Return a transparent heuristic risk assessment for a URL."""
    raw_url = (raw_url or "").strip()
    if not raw_url:
        raise ValueError("Enter a URL to analyze.")

    candidate = raw_url if "://" in raw_url else "https://" + raw_url
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower().strip(".")
    if not host or "." not in host and host != "localhost":
        raise ValueError("Enter a valid domain, for example example.com.")
    if parsed.scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs can be analyzed.")

    reasons = []
    score = 0

    if parsed.scheme == "http":
        score += 15
        reasons.append(("No HTTPS", "The URL uses HTTP, so the connection is not protected by HTTPS."))

    try:
        ipaddress.ip_address(host)
        score += 25
        reasons.append(("IP address host", "The URL uses an IP address instead of a normal domain name."))
    except ValueError:
        pass

    if host in SHORTENERS:
        score += 20
        reasons.append(("URL shortener", "A shortened URL hides the final destination."))

    if "@" in parsed.netloc:
        score += 20
        reasons.append(("At symbol in address", "The @ character can make a misleading URL."))

    if len(host) > 30:
        score += 10
        reasons.append(("Long domain", "The domain name is unusually long."))

    if host.count("-") >= 2:
        score += 10
        reasons.append(("Multiple hyphens", "The domain contains multiple hyphens."))

    if host.count(".") >= 3:
        score += 10
        reasons.append(("Many subdomains", "Several subdomain levels can be used to disguise a destination."))

    lower_url = candidate.lower()
    found_words = sorted(word for word in SUSPICIOUS_WORDS if word in lower_url)
    if found_words:
        score += min(20, 5 * len(found_words))
        reasons.append(("Sensitive keywords", "Found: " + ", ".join(found_words) + "."))

    if len(candidate) > 100:
        score += 10
        reasons.append(("Very long URL", "Long URLs can obscure the actual destination."))

    score = min(score, 100)
    if score >= 50:
        label, level = "High Risk", "high"
    elif score >= 25:
        label, level = "Suspicious", "medium"
    else:
        label, level = "Lower Risk", "low"

    if not reasons:
        reasons.append(("No obvious heuristic flags", "This URL did not trigger the checks included in this demo."))

    return {
        "url": candidate,
        "host": host,
        "score": score,
        "label": label,
        "level": level,
        "reasons": reasons,
        "disclaimer": "This is an educational heuristic checker, not a guarantee that a website is safe. It does not visit the URL or verify the website's reputation."
    }

@app.route("/", methods=["GET", "POST"])
def index():
    result = None
    error = None
    if request.method == "POST":
        try:
            result = analyze_url(request.form.get("url", ""))
        except ValueError as exc:
            error = str(exc)
    return render_template("index.html", result=result, error=error)

if __name__ == "__main__":
    app.run(debug=True)
