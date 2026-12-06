# Email Threat Analyzer (SIH26106)
Run (Python 3.9+, no installs): `python3 server.py` then open http://127.0.0.1:8000
Self-test: `python3 test_engine.py`

- Detection is rule-based (no machine learning): header, link, lookalike-domain, keyword and scam-pattern rules.
- Screenshot reading uses Apple's Vision text recognition via `ocr.swift`, so it works on macOS only
  (compiled automatically with `swiftc` on first use). On other systems paste text or upload an .eml instead.
