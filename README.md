# PhishGuard — URL Risk Analyzer

**Author:** Nirgam Waydande  
**Type:** Educational cybersecurity mini project  
**Stack:** Python, Flask, HTML, CSS

## Overview
PhishGuard is a small web application that checks a submitted URL for common phishing warning signs. It uses transparent, rule-based heuristics and explains which checks were triggered.

## Features
- Accepts a URL or domain name
- Checks for HTTP (rather than HTTPS), IP-address hosts, known URL shorteners, `@` in the address, long domains/URLs, multiple hyphens, many subdomains, and sensitive-looking keywords
- Produces a 0–100 heuristic score and a Lower Risk / Suspicious / High Risk label
- Explains each triggered signal
- Does not visit, crawl, or submit the entered URL to a third-party service

## Run locally
1. Install Python 3.10 or newer.
2. Open this folder in VS Code.
3. Create and activate a virtual environment:
   - Windows: `py -m venv .venv` then `.venv\\Scripts\\activate`
   - macOS/Linux: `python3 -m venv .venv` then `source .venv/bin/activate`
4. Install dependencies: `pip install -r requirements.txt`
5. Start the app: `python app.py`
6. Open `http://127.0.0.1:5000` in your browser.

## Test examples
Try `http://example.com`, `https://bit.ly/example`, and a made-up long URL containing words such as `verify` or `account`. Do not use a real suspicious link in a browser.

## Limitations and responsible use
This is **not an AI model**, antivirus product, browser protection extension, or definitive phishing detector. The score is a simple educational heuristic and can produce false positives and false negatives. A low score does not prove a site is safe. The app does not check domain age, DNS, certificates, threat-intelligence feeds, page content, or redirects. Never enter passwords or sensitive information into a website just because this tool gives it a lower-risk label.

## Future improvements
- Add unit tests and a larger, reviewed test dataset
- Add safe DNS/domain reputation integrations with clear privacy notices
- Add a browser extension interface
- Evaluate precision/recall on a labeled phishing URL dataset
