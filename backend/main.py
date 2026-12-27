from typing import List, Optional
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from detector import analyze_message

load_dotenv()

app = FastAPI(
    title="PhishGuard Zero-Shot API",
    description="Grammarly-like real-time phishing & scam detection API for SMS, Email, and Chat.",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class AnalyzeRequest(BaseModel):
    text: str = Field(..., description="Message, SMS, email body, or URL to inspect")
    channel: str = Field(default="sms", description="sms | email | whatsapp | url")
    sender: Optional[str] = Field(default=None, description="Optional sender name/number/email")
    use_llm: bool = Field(default=True, description="Use Gemini zero-shot if GEMINI_API_KEY is available")
    api_key: Optional[str] = Field(default=None, description="Optional user-supplied Gemini API key")


class BatchAnalyzeRequest(BaseModel):
    items: List[AnalyzeRequest]


@app.get("/health")
def health_check():
    return {"status": "ok", "service": "PhishGuard Zero-Shot API"}


@app.post("/api/analyze")
def analyze_endpoint(req: AnalyzeRequest):
    result = analyze_message(
        text=req.text,
        channel=req.channel,
        use_llm=req.use_llm,
        api_key_override=req.api_key,
    )
    return {
        "sender": req.sender,
        "channel": req.channel,
        "text": req.text,
        **result.__dict__,
    }


@app.post("/api/analyze/batch")
def analyze_batch_endpoint(req: BatchAnalyzeRequest):
    results = []
    for item in req.items:
        res = analyze_message(
            text=item.text,
            channel=item.channel,
            use_llm=item.use_llm,
            api_key_override=item.api_key,
        )
        results.append({
            "sender": item.sender,
            "channel": item.channel,
            "text": item.text,
            **res.__dict__,
        })
    return {"results": results}


@app.get("/api/samples")
def get_samples():
    return {
        "samples": [
            {
                "id": "sms-1",
                "channel": "sms",
                "sender": "HDFC-ALERT",
                "text": "URGENT: Your HDFC bank account has been suspended due to incomplete KYC. Update PAN immediately within 24 hours at http://hdfc-kyc-update.xyz/verify or your balance will be frozen.",
            },
            {
                "id": "email-1",
                "channel": "email",
                "sender": "security@paypaI-support.tk",
                "text": "Final Notice: Unusual sign-in detected. Confirm your password and billing info now via https://docs.google.com/forms/d/e/fake-paypal-login to avoid account termination.",
            },
            {
                "id": "whatsapp-1",
                "channel": "whatsapp",
                "sender": "+91 98XXX XXXXX",
                "text": "Congratulations! You have won a Rs. 25,000 Amazon cashback reward. Click https://bit.ly/claim-prize-now and share your OTP to receive instant UPI transfer.",
            },
            {
                "id": "sms-safe",
                "channel": "sms",
                "sender": "VM-AMAZON",
                "text": "Your Amazon order #402-8819201 has been shipped and will arrive tomorrow by 8 PM. Track it anytime in the Amazon app.",
            },
        ]
    }
