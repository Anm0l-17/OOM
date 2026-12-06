from engine import ThreatAnalyzer
from samples import SAMPLES

a = ThreatAnalyzer()
r = {k: a.analyze(v) for k, v in SAMPLES.items()}
for k, v in r.items():
    print(k, v.score, v.verdict, [f.rule for f in v.findings])
assert r["Phishing (bank)"].verdict == "Dangerous"
assert r["Lottery scam"].verdict in ("Suspicious", "Dangerous")
assert r["Legitimate"].verdict == "Safe"
assert r["Legitimate bank alert"].verdict == "Safe"
MP = """From: "SBI" <x@sbi-secure.top>
Subject: Urgent
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=B

--B
Content-Type: text/plain
Content-Transfer-Encoding: quoted-printable

Verify your account immediately, enter OTP at http://sbi-secure.top/login
--B
Content-Type: application/zip; name="a.zip"
Content-Disposition: attachment; filename="a.zip"

x
--B--
"""
assert a.analyze(MP).verdict == "Dangerous"
assert a.analyze("hello there").verdict == "Safe"  # headerless input
for t in ["Dear customer, your SBI account has been blocked. Update KYC now at http://sbi-kyc.top/x",
          "Your parcel is held at customs. Pay Rs 450 customs duty via UPI to release delivery. Call +91 98765 43210",
          "This is CBI. A parcel in your name contains narcotics. You will face arrest unless you transfer funds."]:
    assert a.analyze(t).verdict == "Dangerous", t
assert a.analyze("Congratulations! You won a lucky draw. Claim your prize now!!!").verdict != "Safe"
for t in ["Hi, are we still on for lunch tomorrow? I can pay for the coffee this time.",
          "Hi team, the lab report is due Monday. Please upload your project report to Classroom."]:
    assert a.analyze(t).verdict == "Safe", t
for t in ["Dear Customer, Rs 5,000 has been debited from your account via UPI transfer to Swiggy. If not done by you, call 1800 202 6161.",
          "Your Amazon package will be delivered today. Pay Rs 499 cash on delivery.",
          "Your refund of Rs 1,299 has been processed to your UPI ID.",
          "SBI never asks you to share OTP or transfer money. Beware of fake calls from police or CBI.",
          "Congratulations! You have been selected for the next round of interviews.",
          "Your IRCTC ticket is booked. For help call 139."]:
    assert a.analyze(t).verdict == "Safe", t
# regression: realistic scams (no scheme on links, "do not" inside the threat) and tricky legit mail
for t in ["Your HDFC account is on hold due to incomplete KYC. Update now at hdfc-kyc-verify.com",
          "Your account will be blocked if you do not update KYC and share OTP immediately.",
          "Pay pending amount of Rs 1,240 via link bescom-pay.in to avoid disconnection",
          "FedEx: your parcel was seized by Mumbai customs. Press 1 to speak to an officer."]:
    assert a.analyze(t).verdict != "Safe", t
for t in ["As per RBI guidelines please complete your KYC update at your nearest branch. HDFC Bank will never ask for your OTP.",
          "Registration fee paid: Rs 8,000. Limited time: early bird closes soon."]:
    assert a.analyze(t).verdict == "Safe", t
ci = a.analyze(SAMPLES["Clickbait (internship)"])
assert ci.verdict == "Suspicious" and {"Deceptive subject line", "Informal, non-official writing style"} <= {f.rule for f in ci.findings}, ci.score
FORMAL = """From: hr@company.com
Subject: Congratulations on your selection

Dear Priya,

We are pleased to inform you that you have been selected for the position of Software Engineer. Please find your offer letter attached; your date of joining is 5 January, and the compensation details are in the letter.

Kindly confirm your acceptance by replying to this email by 20 December.

Regards,
HR Team
"""
assert a.analyze(FORMAL).verdict == "Safe"
assert a.analyze("Subject: Congratulations! You have been selected for the next round of interviews.\n\nPlease bring your ID.").verdict == "Safe"
LINES = "\n\n".join(["Hi!"] + [f"Line number {i} of the message." for i in range(8)])
assert any(f.rule.startswith("Informal") for f in a.analyze("Subject: x\n\n" + LINES).findings)
assert not any(f.rule.startswith("Informal") for f in a.analyze("Your parcel is held. Pay now.").findings)
print("ALL PASS")
