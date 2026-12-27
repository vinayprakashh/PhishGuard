import json
import os
import re
import time
from dataclasses import dataclass, asdict
from typing import List, Optional
from urllib.parse import urlparse

try:
    from google import genai
    from google.genai import types
    HAS_GENAI = True
except ImportError:
    HAS_GENAI = False


TRUSTED_CLOUD_HOSTS = {
    "docs.google.com",
    "drive.google.com",
    "forms.gle",
    "script.google.com",
    "sites.google.com",
    "forms.office.com",
    "sharepoint.com",
    "onedrive.live.com",
    "notion.site",
}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "cutt.ly",
    "rb.gy",
    "ow.ly",
    "is.gd",
    "shorturl.at",
    "tiny.cc",
}

SUSPICIOUS_TLDS = {
    ".xyz", ".top", ".click", ".tk", ".ml", ".ga", ".cf", ".gq",
    ".buzz", ".loan", ".work", ".vip", ".icu", ".rest", ".cam",
}

IMPERSONATED_BRANDS = [
    "paypal", "apple", "icloud", "microsoft", "office365", "google", "gmail",
    "amazon", "netflix", "sbi", "hdfc", "icici", "axis", "kotak", "paytm",
    "phonepe", "gpay", "upi", "irs", "fedex", "dhl", "usps", "whatsapp",
    "binance", "coinbase", "metamask",
]

SAFE_OFFICIAL_DOMAINS = {
    "paypal.com", "apple.com", "icloud.com", "microsoft.com", "google.com",
    "amazon.com", "amazon.in", "netflix.com", "onlinesbi.sbi", "sbi.co.in",
    "hdfcbank.com", "icicibank.com", "axisbank.com", "kotak.com", "paytm.com",
    "phonepe.com", "fedex.com", "dhl.com", "usps.com", "whatsapp.com",
    "binance.com", "coinbase.com",
}

PHISHING_PATTERNS = [
    # Urgency / Fear
    (r"\b(account\s+(?:has\s+been\s+)?(?:suspended|blocked|locked|restricted|terminated|frozen))\b",
     "high", "Urgency & Fear", "Creates false panic about account suspension to rush you into clicking."),
    (r"\b(within\s+\d+\s+(?:hours?|hrs?|minutes?|mins?)|act\s+now|immediately|urgent\s+action|last\s+warning|final\s+notice)\b",
     "medium", "Artificial Urgency", "Pressures you to act quickly without verifying the sender."),
    (r"\b(legal\s+action|arrest\s+warrant|police\s+case|customs\s+seized|tax\s+penalty)\b",
     "high", "Intimidation Scam", "Uses fake legal or government threats to coerce payment or data."),
    # Credential / OTP / KYC
    (r"\b(share\s+(?:your\s+)?(?:otp|pin|cvv|password)|do\s+not\s+share\s+with\s+anyone\s+except)\b",
     "high", "Credential / OTP Theft", "Asks for sensitive OTP, PIN, or CVV—legitimate services never ask for these."),
    (r"\b((?:update|verify|complete|re-?activate)\s+(?:your\s+)?(?:kyc|pan|aadhaar|bank\s+details|billing|payment\s+info))\b",
     "high", "KYC / Identity Phishing", "Common banking/wallet scam tricking users into entering KYC or card details."),
    # Financial / Reward / Job Lures
    (r"\b(you\s+(?:have\s+)?won|claim\s+(?:your\s+)?(?:prize|reward|lottery|bonus|refund|cashback)|congratulations!?\s+you)\b",
     "high", "Too-Good-To-Be-True Lure", "Promises unexpected prizes, refunds, or rewards to steal credentials or fees."),
    (r"\b(earn\s+(?:rs\.?|inr|\$|usd)?\s*\d[\d,]*\s*(?:per\s+day|daily|weekly)|part[-\s]?time\s+job\s+offer)\b",
     "medium", "Task / Job Scam", "Classic advance-fee or Telegram/WhatsApp task-scam recruitment hook."),
]

URL_REGEX = re.compile(r"(https?://[^\s<>\"'\)\]]+|(?:www\.)[^\s<>\"'\)\]]+)", re.IGNORECASE)


@dataclass
class HighlightSpan:
    text: str
    start: int
    end: int
    severity: str  # "high" | "medium" | "low"
    category: str
    reason: str


@dataclass
class AnalysisResult:
    verdict: str  # "safe" | "suspicious" | "phishing"
    risk_score: int  # 0-100
    attack_type: str
    summary: str
    recommended_action: str
    highlights: List[dict]
    urls_found: List[str]
    engine_used: str
    latency_ms: int


def _extract_registered_domain(netloc: str) -> str:
    host = netloc.split(":")[0].lower().strip(".")
    parts = host.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _analyze_url(url: str, start: int, end: int, full_text: str) -> tuple[int, Optional[HighlightSpan]]:
    normalized = url if url.lower().startswith(("http://", "https://")) else f"http://{url}"
    parsed = urlparse(normalized)
    host = (parsed.hostname or "").lower()
    reg_domain = _extract_registered_domain(host)
    path_query = f"{parsed.path}?{parsed.query}".lower()
    text_lower = full_text.lower()

    reasons = []
    score = 0
    severity = "medium"
    category = "Suspicious Link"

    # 1. IP address URL
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        score += 45
        severity = "high"
        category = "Raw IP URL"
        reasons.append("Uses a raw IP address instead of a legitimate domain name.")

    # 2. Punycode / Homoglyph
    if "xn--" in host:
        score += 40
        severity = "high"
        category = "Lookalike (IDN) Domain"
        reasons.append("Uses Punycode characters that can visually spoof trusted brands.")

    # 3. URL Shortener
    if host in URL_SHORTENERS or reg_domain in URL_SHORTENERS:
        score += 25
        category = "Hidden Shortened URL"
        reasons.append("Shortened link hides the real destination website.")

    # 4. Trusted Infrastructure Abuse (fixes Zero-shot-phishing blind spot!)
    if host in TRUSTED_CLOUD_HOSTS or reg_domain in {"forms.gle"}:
        credential_words = ("login", "password", "verify", "kyc", "otp", "bank", "suspend", "claim", "wallet")
        if any(w in text_lower or w in path_query for w in credential_words):
            score += 40
            severity = "high"
            category = "Abused Cloud Form/Doc"
            reasons.append(f"Hosted on {host}, which attackers abuse to host fake login/KYC forms.")

    # 5. Suspicious TLD
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 25
        category = "High-Risk Domain TLD"
        reasons.append("Uses a cheap/high-abuse top-level domain often seen in phishing.")

    # 6. Brand impersonation & homoglyph lookalikes in non-official domain
    norm_host = host.replace("0", "o").replace("1", "l").replace("rn", "m")
    for brand in IMPERSONATED_BRANDS:
        if (brand in host or brand in norm_host) and reg_domain not in SAFE_OFFICIAL_DOMAINS:
            score += 42
            severity = "high"
            category = "Brand Impersonation URL"
            reasons.append(f"Impersonates '{brand}' using an unofficial or lookalike domain ({host}).")
            break

    # 7. '@' credential/redirect obfuscation in URL
    if "@" in url:
        score += 35
        severity = "high"
        category = "URL Redirect Trick"
        reasons.append("Uses '@' in the URL to mask the real destination domain.")

    # 8. HTTP (unencrypted) with login/verify keywords
    if normalized.startswith("http://") and any(k in path_query for k in ("login", "verify", "signin", "kyc", "bank")):
        score += 20
        reasons.append("Unencrypted HTTP link asking for sensitive verification.")

    # 9. Legitimate official domain dampening (reduces false positives on real alerts)
    if reg_domain in SAFE_OFFICIAL_DOMAINS and score == 0:
        return 0, None

    if score > 0:
        return score, HighlightSpan(
            text=url,
            start=start,
            end=end,
            severity=severity,
            category=category,
            reason=" ".join(reasons),
        )
    return 0, None


def heuristic_analyze(text: str) -> tuple[int, List[HighlightSpan], List[str], str]:
    score = 0
    highlights: List[HighlightSpan] = []
    urls_found: List[str] = []
    attack_types: List[str] = []

    # Check URLs
    for match in URL_REGEX.finditer(text):
        url = match.group(0)
        urls_found.append(url)
        url_score, span = _analyze_url(url, match.start(), match.end(), text)
        score += url_score
        if span:
            highlights.append(span)
            attack_types.append(span.category)

    # Check social engineering / phishing text patterns
    for pattern, severity, category, reason in PHISHING_PATTERNS:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            # Avoid overlapping spans
            s, e = match.start(), match.end()
            if any(not (e <= h.start or s >= h.end) for h in highlights):
                continue
            pts = 35 if severity == "high" else 20
            score += pts
            highlights.append(
                HighlightSpan(
                    text=match.group(0),
                    start=s,
                    end=e,
                    severity=severity,
                    category=category,
                    reason=reason,
                )
            )
            attack_types.append(category)

    score = min(100, score)
    primary_attack = attack_types[0] if attack_types else "Safe"
    return score, highlights, urls_found, primary_attack


def _call_gemini_zero_shot(text: str, channel: str, api_key: str) -> Optional[dict]:
    if not HAS_GENAI or not api_key:
        return None

    client = genai.Client(api_key=api_key)
    prompt = f"""
You are PhishGuard, a real-time mobile cybersecurity assistant (like Grammarly, but for phishing & scam detection).
Analyze this incoming {channel} message/content and detect if it is phishing, a scam, or safe.

IMPORTANT RULES (from Zero-Shot Phishing research):
1. Do NOT blindly trust `docs.google.com`, `drive.google.com`, `forms.gle`, `script.google.com`, `forms.office.com`, or `sharepoint.com`. If they ask for credentials, KYC, OTP, or payments, classify as phishing.
2. Separate `Registered Domain` from `Subdomain/Path`. Do NOT flag legitimate domains merely for having words like `invoice` or `login` in the path.

Content:
\"\"\"{text}\"\"\"

Respond ONLY with valid JSON:
{{
  "verdict": "safe" | "suspicious" | "phishing",
  "risk_score": <integer 0-100>,
  "attack_type": "<short label, e.g. Credential Harvesting, KYC Scam, OTP Hijack, Brand Impersonation, or Safe>",
  "summary": "<1 concise sentence explaining why>",
  "recommended_action": "<1 short actionable tip for the mobile user>"
}}
"""
    for model_name in ("gemini-2.5-flash", "gemini-2.0-flash"):
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
                config=types.GenerateContentConfig(response_mime_type="application/json"),
            )
            raw = (response.text or "").strip()
            if raw.startswith("```"):
                raw = re.sub(r"^```(?:json)?\s*", "", raw)
                raw = re.sub(r"\s*```$", "", raw)
            data = json.loads(raw)
            data["_model"] = model_name
            return data
        except Exception:
            continue
    return None


def analyze_message(
    text: str,
    channel: str = "sms",
    use_llm: bool = True,
    api_key_override: Optional[str] = None,
) -> AnalysisResult:
    t0 = time.perf_counter()
    clean_text = (text or "").strip()
    if not clean_text:
        return AnalysisResult(
            verdict="safe",
            risk_score=0,
            attack_type="Empty",
            summary="No content provided to scan.",
            recommended_action="Paste or receive a message to scan.",
            highlights=[],
            urls_found=[],
            engine_used="heuristic",
            latency_ms=0,
        )

    h_score, highlights, urls_found, h_attack = heuristic_analyze(clean_text)

    api_key = api_key_override or os.getenv("GEMINI_API_KEY", "").strip()
    llm_data = _call_gemini_zero_shot(clean_text, channel, api_key) if (use_llm and api_key) else None

    if llm_data:
        llm_score = int(llm_data.get("risk_score", h_score))
        final_score = max(h_score, llm_score) if h_score >= 40 else llm_score
        verdict = llm_data.get("verdict", "safe")
        if final_score >= 65:
            verdict = "phishing"
        elif final_score >= 30 and verdict == "safe":
            verdict = "suspicious"
        attack_type = llm_data.get("attack_type") or h_attack
        summary = llm_data.get("summary") or "Analyzed with Gemini Zero-Shot + Heuristic Guard."
        recommended_action = llm_data.get("recommended_action") or (
            "Do not click links or share OTP/PIN. Delete and block sender."
            if verdict == "phishing"
            else "Verify the sender through an official app before acting."
            if verdict == "suspicious"
            else "No phishing indicators detected."
        )
        engine_used = f"hybrid ({llm_data.get('_model', 'gemini')} + heuristic)"
    else:
        final_score = h_score
        if final_score >= 60:
            verdict = "phishing"
            summary = f"High-risk {h_attack.lower()} detected. Contains deceptive urgency or malicious link patterns."
            recommended_action = "Do NOT tap the link or reply with OTP/PIN. Block this sender immediately."
        elif final_score >= 25:
            verdict = "suspicious"
            summary = f"Suspicious {h_attack.lower()} pattern found. Proceed with caution."
            recommended_action = "Verify independently via the official app or website before taking action."
        else:
            verdict = "safe"
            summary = "No phishing links or social engineering tricks detected."
            recommended_action = "Looks safe, though always stay alert for unexpected requests."
        attack_type = h_attack
        engine_used = "heuristic-fastpath"

    highlights_sorted = sorted(highlights, key=lambda x: x.start)
    latency_ms = int((time.perf_counter() - t0) * 1000)

    return AnalysisResult(
        verdict=verdict,
        risk_score=final_score,
        attack_type=attack_type,
        summary=summary,
        recommended_action=recommended_action,
        highlights=[asdict(h) for h in highlights_sorted],
        urls_found=urls_found,
        engine_used=engine_used,
        latency_ms=latency_ms,
    )


def analyze_screenshot(
    image_bytes: bytes,
    mime_type: str = "image/png",
    channel: str = "sms",
    api_key_override: Optional[str] = None,
) -> dict:
    """Analyze a pasted/uploaded message screenshot using Gemini Vision + heuristic span highlighting."""
    t0 = time.perf_counter()
    api_key = (api_key_override or os.getenv("GEMINI_API_KEY", "")).strip()

    if not HAS_GENAI or not api_key:
        return {
            "needs_client_ocr": True,
            "extracted_text": "",
            "verdict": "suspicious",
            "risk_score": 0,
            "attack_type": "Needs OCR",
            "summary": "Gemini API key not configured on server; falling back to browser OCR.",
            "recommended_action": "Running local browser OCR on your screenshot...",
            "highlights": [],
            "urls_found": [],
            "engine_used": "client-ocr-fallback",
            "latency_ms": int((time.perf_counter() - t0) * 1000),
        }

    client = genai.Client(api_key=api_key)
    prompt = f"""
You are VerifyPoint, an expert mobile cybersecurity threat analyst.
Inspect this screenshot of a {channel} message/email/chat:
1. Transcribe the exact visible message text (including sender header and any URLs) into "extracted_text".
2. Classify whether it is "safe", "suspicious", or "phishing" with a "risk_score" from 0 to 100.
3. Do NOT blindly trust docs.google.com, drive.google.com, forms.gle, or forms.office.com if they ask for passwords, OTP, KYC, or payments.

Respond ONLY with valid JSON:
{{
  "extracted_text": "<transcribed text from screenshot>",
  "verdict": "safe" | "suspicious" | "phishing",
  "risk_score": <integer 0-100>,
  "attack_type": "<short label>",
  "summary": "<1 concise sentence explaining why>",
  "recommended_action": "<1 short actionable tip>"
}}
"""
    for model_name in ("gemini-2.5-flash", "gemini-2.0-flash"):
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=[
                    types.Part.from_bytes(data=image_bytes, mime_type=mime_type),
                    prompt,
                ],
                config=types.GenerateContentConfig(response_mime_type="application/json"),
            )
            raw = (response.text or "").strip()
            if raw.startswith("```"):
                raw = re.sub(r"^```(?:json)?\s*", "", raw)
                raw = re.sub(r"\s*```$", "", raw)
            data = json.loads(raw)
            extracted = str(data.get("extracted_text", "")).strip()
            h_score, highlights, urls_found, h_attack = heuristic_analyze(extracted)
            llm_score = int(data.get("risk_score", h_score))
            final_score = max(h_score, llm_score) if h_score >= 40 else llm_score
            verdict = data.get("verdict", "safe")
            if final_score >= 65:
                verdict = "phishing"
            elif final_score >= 30 and verdict == "safe":
                verdict = "suspicious"

            return {
                "needs_client_ocr": False,
                "extracted_text": extracted,
                "verdict": verdict,
                "risk_score": final_score,
                "attack_type": data.get("attack_type") or h_attack,
                "summary": data.get("summary") or "Screenshot analyzed with Gemini Vision.",
                "recommended_action": data.get("recommended_action") or "Verify before clicking any link.",
                "highlights": [asdict(h) for h in sorted(highlights, key=lambda x: x.start)],
                "urls_found": urls_found,
                "engine_used": f"vision ({model_name} + heuristic)",
                "latency_ms": int((time.perf_counter() - t0) * 1000),
            }
        except Exception:
            continue

    return {
        "needs_client_ocr": True,
        "extracted_text": "",
        "verdict": "suspicious",
        "risk_score": 0,
        "attack_type": "Vision Fallback",
        "summary": "Vision model unavailable; using browser OCR.",
        "recommended_action": "Running local browser OCR...",
        "highlights": [],
        "urls_found": [],
        "engine_used": "client-ocr-fallback",
        "latency_ms": int((time.perf_counter() - t0) * 1000),
    }
