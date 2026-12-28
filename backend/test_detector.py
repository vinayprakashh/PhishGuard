from fastapi.testclient import TestClient
from detector import analyze_message
from main import app

client = TestClient(app)


def test_phishing_sms_kyc_detection():
    msg = (
        "URGENT: Your HDFC bank account has been suspended. "
        "Update KYC within 24 hours at http://hdfc-kyc-update.xyz/verify"
    )
    res = analyze_message(msg, channel="sms", use_llm=False)
    assert res.verdict == "phishing"
    assert res.risk_score >= 60
    assert len(res.highlights) >= 2
    assert "http://hdfc-kyc-update.xyz/verify" in res.urls_found


def test_trusted_cloud_form_phishing_blindspot_fixed():
    msg = "Verify your PayPal password and OTP immediately at https://docs.google.com/forms/d/e/1FAIpQLSf/viewform"
    res = analyze_message(msg, channel="email", use_llm=False)
    assert res.verdict == "phishing"
    assert any(h["category"] == "Abused Cloud Form/Doc" for h in res.highlights)


def test_safe_delivery_sms():
    msg = "Your Amazon order #402-8819201 has been shipped and will arrive tomorrow by 8 PM."
    res = analyze_message(msg, channel="sms", use_llm=False)
    assert res.verdict == "safe"
    assert res.risk_score < 25
    assert res.highlights == []


def test_fastapi_endpoints():
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    resp = client.post(
        "/api/analyze",
        json={
            "text": "You have won a prize! Share your OTP at https://bit.ly/win-now",
            "channel": "whatsapp",
            "use_llm": False,
        },
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["verdict"] == "phishing"
    assert len(data["highlights"]) >= 2


def test_lookalike_homoglyph_and_image_fallback():
    res = analyze_message("Login at https://paypa1-secure.com/verify", channel="email", use_llm=False)
    assert res.risk_score >= 40
    assert any(h["category"] == "Brand Impersonation URL" for h in res.highlights)

    img_resp = client.post(
        "/api/analyze-image",
        json={"image_base64": "aGVsbG8=", "mime_type": "image/png", "channel": "sms"},
    )
    assert img_resp.status_code == 200
    assert "needs_client_ocr" in img_resp.json()


def test_social_engineering_scams_and_safe_messages():
    # 1. Gift card manager scam (no URL)
    gift = analyze_message(
        "Hi, I'm in a meeting and can't talk. Please buy 5 gift cards and send me the codes. Your manager",
        channel="email",
        use_llm=False,
    )
    assert gift.verdict == "phishing"
    assert gift.risk_score >= 75

    # 2. "Hi Mum, new number, send ₹15,000"
    mum = analyze_message(
        "Hi Mum, this is my new number. Please send ₹15,000 urgently today.",
        channel="whatsapp",
        use_llm=False,
    )
    assert mum.verdict == "phishing"
    assert mum.risk_score >= 75

    # 3. Fake KYC SMS
    kyc = analyze_message(
        "Dear customer, your bank account will be blocked today. Update your KYC immediately.",
        channel="sms",
        use_llm=False,
    )
    assert kyc.verdict == "phishing"
    assert kyc.risk_score >= 75

    # 4. Genuine OTP with "do not share"
    otp = analyze_message(
        "Your OTP for netbanking login is 482910. Valid for 5 minutes. Do NOT share this OTP with anyone.",
        channel="sms",
        use_llm=False,
    )
    assert otp.verdict == "safe"
    assert otp.risk_score < 25

    # 5. Normal team lunch email
    lunch = analyze_message(
        "Hi team, I'm in a meeting right now. Let's have team lunch at 1 PM today.",
        channel="email",
        use_llm=False,
    )
    assert lunch.verdict == "safe"
    assert lunch.risk_score < 25

    # 6. Nothing matches => "No known warning signs found."
    plain = analyze_message("Hello, see you at the library at 4 PM.", channel="sms", use_llm=False)
    assert plain.risk_score == 0
    assert "No known warning signs found" in plain.summary
