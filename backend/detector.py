import json
import os
import re
import time
import unicodedata
from dataclasses import dataclass, asdict
from typing import List, Optional
from urllib.parse import parse_qs, unquote, urlparse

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

CYRILLIC_CONFUSABLES = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
    "А": "a", "Е": "e", "О": "o", "Р": "p", "С": "c", "Х": "x", "У": "y", "І": "i",
})

ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")

PHISHING_PATTERNS = [
    # Urgency & Fear
    (r"\b(account\s+(?:has\s+been\s+|will\s+be\s+)?(?:suspended|blocked|locked|restricted|terminated|frozen))\b",
     "high", "Urgency & Fear", "Threatens account suspension or blocking to rush you into acting."),
    (r"\b(within\s+\d+\s+(?:hours?|hrs?|minutes?|mins?)|act\s+now|immediately|urgent\s+action|last\s+warning|final\s+notice)\b",
     "medium", "Artificial Urgency", "Pressures you to act quickly without verifying the sender."),
    (r"\b(today|asap|right\s+now)\b",
     "low", "Weak Urgency", "Mild time-pressure cue ('today' / 'ASAP')."),
    (r"\b(legal\s+action|arrest\s+warrant|police\s+case|customs\s+seized|tax\s+penalty)\b",
     "high", "Intimidation Scam", "Uses fake legal or government threats to coerce payment or data."),
    # Credential / OTP / KYC (safe-OTP 'do not share' is excluded in heuristic_analyze)
    (r"\b((?:share|send|provide|enter|confirm|reply\s+with)\s+(?:your\s+|me\s+)?(?:account\s+number|otp|pin|cvv|password))\b",
     "high", "Credential / OTP Theft", "Asks for sensitive OTP, PIN, or account credentials—legitimate services never ask for these."),
    (r"\b((?:update|verify|complete|re-?activate|re-?verification)\s+(?:your\s+)?(?:kyc|pan|aadhaar|bank\s+details|billing|payment\s+info)|requires\s+re-?verification)\b",
     "high", "KYC / Identity Phishing", "Common banking/wallet scam tricking users into entering KYC or card details."),
    # Gift Card & Payment Requests (Social Engineering without URLs)
    (r"\b(send\s+(?:me\s+)?(?:the\s+)?(?:gift\s+card\s+)?codes?|gift\s+card\s+codes?)\b",
     "high", "Gift Card Code Request", "Asking for gift card codes is a classic, irreversible scam tactic."),
    (r"\b((?:buy|purchase|get|send|transfer)\s+(?:\d+\s+)?(?:gift\s+cards?|vouchers?|itunes|google\s+play|amazon\s+pay)|(?:send|transfer)\s+(?:me\s+)?(?:rs\.?|inr|₹|\$|usd)\s*[\d,]+|upi\s+(?:id|transfer|payment)|bank\s+transfer|bitcoin|usdt|crypto)\b",
     "medium", "Payment Request", "Requests money, gift cards, vouchers, UPI, bank transfer, or crypto."),
    # Impersonation (Manager, CEO, Family New Number, Bank, Govt, Delivery)
    (r"\b(your\s+(?:manager|boss|ceo|director)|new\s+number|lost\s+my\s+phone|hi\s+(?:mum|mom|dad)|(?:from|this\s+is)\s+(?:the\s+)?(?:ceo|manager|bank\s+security|customs|fedex|dhl|income\s+tax))\b",
     "medium", "Impersonation", "Claims authority (manager/CEO/bank/govt) or a family member with a new number."),
    # Blocking Verification & Secrecy
    (r"\b(can'?t\s+talk|cannot\s+talk|unable\s+to\s+talk|keep\s+(?:this|it)\s+confidential|don'?t\s+tell\s+anyone|do\s+not\s+tell\s+anyone|between\s+us)\b",
     "medium", "Verification Blocker", "Discourages calling or checking with others to confirm the request."),
    (r"\b(in\s+a\s+meeting)\b",
     "low", "Meeting Excuse", "Mentions being in a meeting (harmless alone, risky when paired with payment requests)."),
    # Financial / Reward / Job Lures
    (r"\b(you\s+(?:have\s+)?won|claim\s+(?:your\s+)?(?:prize|reward|lottery|bonus|refund|cashback)|congratulations!?\s+you)\b",
     "high", "Too-Good-To-Be-True Lure", "Promises unexpected prizes, refunds, or rewards to steal credentials or fees."),
    (r"\b(earn\s+(?:rs\.?|inr|\$|usd)?\s*\d[\d,]*\s*(?:per\s+day|daily|weekly)|part[-\s]?time\s+job\s+offer)\b",
     "medium", "Task / Job Scam", "Classic advance-fee or Telegram/WhatsApp task-scam recruitment hook."),
    # Multilingual & Transliterated Scam Signals (Hindi, Kannada, Hinglish, Kanglish)
    (r"(बंद\s*कर\s*दिया\s*जाएगा|खाता.*?(?:बंद|स्थगित)|ओटीपी\s*साझा|OTP\s*साझा|तुरंत\s*अपना\s*OTP)",
     "high", "Hindi Phishing Scam", "Hindi scam pattern threatening account closure or requesting OTP/KYC."),
    (r"(ಖಾತೆ\s*ಸ್ಥಗಿತಗೊಂಡಿದೆ|OTP\s*ಹಂಚಿಕೊಳ್ಳಿ|ತಕ್ಷಣ\s*ನಿಮ್ಮ\s*OTP|ಬ್ಯಾಂಕ್\s*ಖಾತೆ.*?ಸ್ಥಗಿತ)",
     "high", "Kannada Phishing Scam", "Kannada scam pattern claiming bank suspension or requesting OTP."),
    (r"\b(band\s+ho\s+jayega|kyc\s+(?:bhar|update\s+maadi)|otp\s+bhej|account\s+block\s+aagide)\b",
     "high", "Regional Scam Lure", "Transliterated Hinglish/Kanglish scam requesting KYC update or OTP."),
]

URL_REGEX = re.compile(
    r"(https?://[^\s<>\"'\)\]]+|(?:www\.)[^\s<>\"'\)\]]+|"
    r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|in|xyz|top|tk|ml|ga|cf|gq|example|test|invalid)/[^\s<>\"'\)\]]+)",
    re.IGNORECASE,
)


@dataclass
class HighlightSpan:
    text: str
    start: int
    end: int
    severity: str
    category: str
    reason: str


@dataclass
class AnalysisResult:
    verdict: str
    risk_score: int
    attack_type: str
    summary: str
    recommended_action: str
    highlights: List[dict]
    urls_found: List[str]
    engine_used: str
    latency_ms: int


def _normalize_text(text: str) -> str:
    """Strip zero-width/invisible characters and apply NFKC normalization."""
    stripped = ZERO_WIDTH_RE.sub("", text or "")
    return unicodedata.normalize("NFKC", stripped)


def _extract_registered_domain(netloc: str) -> str:
    host = netloc.split(":")[0].lower().strip(".")
    parts = host.split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _is_nonstandard_ip(host: str) -> bool:
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        return True
    if re.fullmatch(r"\d{8,10}", host):  # Decimal integer IP
        return True
    if re.fullmatch(r"0x[0-9a-f]+(?:\.0x[0-9a-f]+){3}", host, re.IGNORECASE):  # Hex IP
        return True
    if re.fullmatch(r"0[0-7]+(?:\.0[0-7]+){3}", host):  # Octal IP
        return True
    return False


def _has_cyrillic_or_mixed_homoglyph(host: str) -> bool:
    has_cyrillic = any("\u0400" <= ch <= "\u04ff" for ch in host)
    has_latin = any("a" <= ch.lower() <= "z" for ch in host)
    return has_cyrillic and has_latin


def _analyze_url(url: str, start: int, end: int, full_text: str) -> tuple[int, Optional[HighlightSpan]]:
    normalized = url if url.lower().startswith(("http://", "https://")) else f"http://{url}"
    parsed = urlparse(normalized)
    raw_host = (parsed.hostname or "").lower()
    decoded_host = unquote(raw_host).lower()
    reg_domain = _extract_registered_domain(decoded_host)
    path_query = f"{parsed.path}?{parsed.query}".lower()
    text_lower = full_text.lower()

    reasons = []
    score = 0
    severity = "medium"
    category = "Suspicious Link"

    # 1. Raw or obfuscated IP URL (dotted, decimal, hex, octal)
    if _is_nonstandard_ip(decoded_host):
        score += 45
        severity = "high"
        category = "Raw/Obfuscated IP URL"
        reasons.append("Uses a raw or obfuscated IP address instead of a legitimate domain name.")

    # 2. Cyrillic / Mixed-script Homoglyph or Brand-Spoofing Punycode
    if _has_cyrillic_or_mixed_homoglyph(decoded_host):
        score += 45
        severity = "high"
        category = "Unicode Homoglyph Domain"
        reasons.append("Mixes Cyrillic and Latin characters to visually spoof a trusted brand.")

    if "xn--" in decoded_host:
        try:
            unicode_host = decoded_host.encode("ascii").decode("idna").lower()
        except Exception:
            unicode_host = decoded_host
        norm_uni = unicode_host.replace("0", "o").replace("1", "l").replace("rn", "m")
        if any(b in norm_uni or b in decoded_host or (len(b) >= 5 and b[:2] in norm_uni and b[-3:] in norm_uni) for b in IMPERSONATED_BRANDS):
            score += 40
            severity = "high"
            category = "Lookalike (IDN) Domain"
            reasons.append("Punycode IDN domain resembles a targeted brand.")

    # 3. URL Shortener
    if decoded_host in URL_SHORTENERS or reg_domain in URL_SHORTENERS:
        score += 25
        category = "Hidden Shortened URL"
        reasons.append("Shortened link hides the real destination website.")

    # 4. Trusted Infrastructure Abuse
    if decoded_host in TRUSTED_CLOUD_HOSTS or reg_domain in {"forms.gle"}:
        credential_words = ("login", "password", "verify", "kyc", "otp", "bank", "suspend", "claim", "wallet")
        if any(w in text_lower or w in path_query for w in credential_words):
            score += 40
            severity = "high"
            category = "Abused Cloud Form/Doc"
            reasons.append(f"Hosted on {decoded_host}, which attackers abuse to host fake login/KYC forms.")

    # 5. Suspicious TLD
    if any(decoded_host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        score += 25
        category = "High-Risk Domain TLD"
        reasons.append("Uses a high-abuse top-level domain often seen in phishing.")

    # 6. Brand impersonation & homoglyph lookalikes
    latin_host = decoded_host.translate(CYRILLIC_CONFUSABLES)
    norm_host = latin_host.replace("0", "o").replace("1", "l").replace("rn", "m")
    for brand in IMPERSONATED_BRANDS:
        if (brand in latin_host or brand in norm_host) and reg_domain not in SAFE_OFFICIAL_DOMAINS:
            score += 42
            severity = "high"
            category = "Brand Impersonation URL"
            reasons.append(f"Impersonates '{brand}' using an unofficial or lookalike domain ({decoded_host}).")
            break

    # 7. '@' credential/redirect obfuscation
    if "@" in url:
        score += 35
        severity = "high"
        category = "URL Redirect Trick"
        reasons.append("Uses '@' in the URL to mask the real destination domain.")

    # 8. Open-redirect URL inside query parameters
    qs = parse_qs(parsed.query)
    for vals in qs.values():
        for v in vals:
            if re.match(r"https?://", v, re.IGNORECASE):
                redir_host = _extract_registered_domain((urlparse(v).hostname or "").lower())
                if redir_host and redir_host != reg_domain and redir_host not in SAFE_OFFICIAL_DOMAINS:
                    score += 35
                    severity = "high"
                    category = "Open Redirect Chain"
                    reasons.append(f"Redirects externally to an untrusted domain ({redir_host}).")
                    break

    # 9. HTTP (unencrypted) with login/verify keywords
    if normalized.startswith("http://") and any(k in path_query for k in ("login", "verify", "signin", "kyc", "bank")):
        score += 20
        reasons.append("Unencrypted HTTP link asking for sensitive verification.")

    # 10. Clean-looking auth/session endpoint on untrusted domain when paired with session/auth path
    if score == 0 and "/session/auth" in path_query and reg_domain not in SAFE_OFFICIAL_DOMAINS:
        score += 25
        category = "Suspicious Auth Endpoint"
        reasons.append("Generic session/auth endpoint on an unverified domain.")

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


def _analyze_sender_and_headers(sender: Optional[str], text: str) -> tuple[int, List[HighlightSpan]]:
    extra_score = 0
    spans: List[HighlightSpan] = []

    if sender:
        s_lower = sender.lower()
        email_match = re.search(r"<([^>]+)>|([a-z0-9._%+-]+@[a-z0-9.-]+)", s_lower)
        sender_domain = ""
        if email_match:
            addr = email_match.group(1) or email_match.group(2)
            sender_domain = _extract_registered_domain(addr.split("@")[-1])
        for brand in IMPERSONATED_BRANDS:
            if brand in s_lower and sender_domain and sender_domain not in SAFE_OFFICIAL_DOMAINS:
                extra_score += 45
                spans.append(HighlightSpan(
                    text=sender,
                    start=0,
                    end=0,
                    severity="high",
                    category="Spoofed Sender Name",
                    reason=f"Sender display name mentions '{brand}' but originates from '{sender_domain}'.",
                ))
                break

    from_m = re.search(r"^From:\s*.*?@([a-z0-9.-]+)", text, re.IGNORECASE | re.MULTILINE)
    reply_m = re.search(r"^Reply-To:\s*.*?@([a-z0-9.-]+)", text, re.IGNORECASE | re.MULTILINE)
    if from_m and reply_m:
        from_dom = _extract_registered_domain(from_m.group(1))
        reply_dom = _extract_registered_domain(reply_m.group(1))
        if from_dom != reply_dom:
            extra_score += 40
            spans.append(HighlightSpan(
                text=reply_m.group(0),
                start=reply_m.start(),
                end=reply_m.end(),
                severity="high",
                category="Reply-To Mismatch",
                reason=f"Replies go to '{reply_dom}' instead of sender domain '{from_dom}'.",
            ))

    return extra_score, spans


def _analyze_html_tricks(text: str) -> tuple[int, List[HighlightSpan]]:
    extra_score = 0
    spans: List[HighlightSpan] = []

    # Anchor href vs visible link text mismatch
    for m in re.finditer(r'<a\s+[^>]*href=["\']([^"\']+)["\'][^>]*>(.*?)</a>', text, re.IGNORECASE | re.DOTALL):
        href, visible = m.group(1), re.sub(r"<[^>]+>", "", m.group(2)).strip()
        if re.match(r"https?://", visible, re.IGNORECASE):
            href_dom = _extract_registered_domain((urlparse(href).hostname or "").lower())
            vis_dom = _extract_registered_domain((urlparse(visible).hostname or "").lower())
            if href_dom and vis_dom and href_dom != vis_dom:
                extra_score += 45
                spans.append(HighlightSpan(
                    text=m.group(0),
                    start=m.start(),
                    end=m.end(),
                    severity="high",
                    category="HTML Link-Text Mismatch",
                    reason=f"Link displays '{vis_dom}' but actually points to '{href_dom}'.",
                ))

    # Hidden HTML text evasion
    if re.search(r"display\s*:\s*none|font-size\s*:\s*0|visibility\s*:\s*hidden", text, re.IGNORECASE):
        extra_score += 30
        spans.append(HighlightSpan(
            text="hidden HTML styling",
            start=0,
            end=0,
            severity="medium",
            category="Hidden HTML Evasion",
            reason="Contains hidden HTML text commonly used to evade spam/phishing filters.",
        ))

    # Image-only HTML email
    if re.search(r"<img\s+", text, re.IGNORECASE):
        visible_plain = re.sub(r"<[^>]+>", "", text).strip()
        if len(visible_plain) < 20:
            extra_score += 30
            spans.append(HighlightSpan(
                text="<img ...>",
                start=0,
                end=0,
                severity="medium",
                category="Image-Only Email",
                reason="Image-only email with almost no readable text—common tactic to bypass text scanners.",
            ))

    return extra_score, spans


def heuristic_analyze(text: str, sender: Optional[str] = None) -> tuple[int, List[HighlightSpan], List[str], str]:
    score = 0
    highlights: List[HighlightSpan] = []
    urls_found: List[str] = []
    attack_types: List[str] = []

    sender_score, sender_spans = _analyze_sender_and_headers(sender, text)
    score += sender_score
    highlights.extend(sender_spans)
    attack_types.extend(s.category for s in sender_spans)

    html_score, html_spans = _analyze_html_tricks(text)
    score += html_score
    highlights.extend(html_spans)
    attack_types.extend(s.category for s in html_spans)

    for match in URL_REGEX.finditer(text):
        url = match.group(0).rstrip(".,;\"'>")
        urls_found.append(url)
        url_score, span = _analyze_url(url, match.start(), match.start() + len(url), text)
        score += url_score
        if span:
            highlights.append(span)
            attack_types.append(span.category)

    safe_otp_warning = bool(re.search(r"\b(?:do\s+not|don'?t|never)\s+share\b", text, re.IGNORECASE))
    urgency_counted = False

    for pattern, severity, category, reason in PHISHING_PATTERNS:
        for match in re.finditer(pattern, text, re.IGNORECASE):
            s, e = match.start(), match.end()
            if category == "Credential / OTP Theft" and safe_otp_warning:
                continue
            if any(not (e <= h.start or s >= h.end) for h in highlights if h.end > h.start):
                continue
            if category == "Artificial Urgency":
                if urgency_counted:
                    continue
                urgency_counted = True

            if category == "Gift Card Code Request":
                pts = 70
            elif severity == "high":
                pts = 35
            elif category in ("Payment Request", "Impersonation", "Verification Blocker"):
                pts = 20
            elif category in ("Weak Urgency", "Meeting Excuse"):
                pts = 8
            else:
                pts = 20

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

    # Combination scoring: payment or credential request + (impersonation, secrecy/blocker, or urgency) => >= 75
    has_payment_or_cred = any(
        c in ("Payment Request", "Gift Card Code Request", "Credential / OTP Theft", "KYC / Identity Phishing")
        for c in attack_types
    )
    has_social_context = any(
        c in ("Impersonation", "Verification Blocker", "Meeting Excuse", "Urgency & Fear", "Artificial Urgency", "Weak Urgency")
        for c in attack_types
    )
    if has_payment_or_cred and has_social_context:
        score = max(score, 78)

    score = min(100, score)
    primary_attack = attack_types[0] if attack_types else "No Known Warning Signs"
    return score, highlights, urls_found, primary_attack


def _call_gemini_zero_shot(text: str, channel: str, api_key: str) -> Optional[dict]:
    if not HAS_GENAI or not api_key:
        return None

    client = genai.Client(api_key=api_key)
    prompt = f"""
You are VerifyPoint, a real-time mobile cybersecurity assistant (like Grammarly, but for phishing & scam detection).
Analyze this incoming {channel} message/content and detect if it is phishing, a scam, or safe.

IMPORTANT RULES:
1. Do NOT blindly trust `docs.google.com`, `drive.google.com`, `forms.gle`, `script.google.com`, `forms.office.com`, or `sharepoint.com`. If they ask for credentials, KYC, OTP, or payments, classify as phishing.
2. Separate `Registered Domain` from `Subdomain/Path`. Do NOT flag legitimate domains merely for having words like `invoice` or `login` in the path.

Content:
\"\"\"{text}\"\"\"

Respond ONLY with valid JSON:
{{
  "verdict": "safe" | "suspicious" | "phishing",
  "risk_score": <integer 0-100>,
  "attack_type": "<short label>",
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
    sender: Optional[str] = None,
) -> AnalysisResult:
    t0 = time.perf_counter()
    clean_text = _normalize_text(text).strip()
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

    h_score, highlights, urls_found, h_attack = heuristic_analyze(clean_text, sender=sender)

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
        signal_names = list(dict.fromkeys(h.category for h in highlights))
        signal_list = ", ".join(signal_names)
        if final_score >= 60:
            verdict = "phishing"
            summary = f"High-risk signals detected: {signal_list}."
            recommended_action = "Do NOT pay, send codes, click links, or share OTP/PIN. Verify independently via a known number."
        elif final_score >= 25:
            verdict = "suspicious"
            summary = f"Warning signs detected: {signal_list}."
            recommended_action = "Verify independently via the official app or a trusted channel before acting."
        elif signal_names:
            verdict = "safe"
            summary = f"Low-risk signals only ({signal_list}); no strong scam combination detected."
            recommended_action = "Still verify unexpected requests through an official channel."
        else:
            verdict = "safe"
            summary = "No known warning signs found."
            recommended_action = "Always stay alert for unexpected requests, even when no known warning signs are found."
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
            extracted = _normalize_text(str(data.get("extracted_text", ""))).strip()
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
