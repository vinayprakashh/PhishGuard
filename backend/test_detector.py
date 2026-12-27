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
