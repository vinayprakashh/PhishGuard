import { AnalysisResult, Channel, HighlightSpan, Verdict } from './types';

const TRUSTED_CLOUD_HOSTS = new Set([
  'docs.google.com',
  'drive.google.com',
  'forms.gle',
  'script.google.com',
  'forms.office.com',
  'sharepoint.com',
]);

const URL_SHORTENERS = new Set(['bit.ly', 'tinyurl.com', 't.co', 'cutt.ly', 'rb.gy', 'ow.ly', 'is.gd']);
const SUSPICIOUS_TLDS = ['.xyz', '.top', '.click', '.tk', '.ml', '.ga', '.cf', '.gq', '.buzz', '.loan'];
const BRANDS = ['paypal', 'apple', 'microsoft', 'google', 'amazon', 'netflix', 'sbi', 'hdfc', 'icici', 'paytm', 'upi'];
const SAFE_DOMAINS = new Set([
  'paypal.com', 'apple.com', 'microsoft.com', 'google.com', 'amazon.com',
  'amazon.in', 'netflix.com', 'sbi.co.in', 'hdfcbank.com', 'icicibank.com', 'paytm.com',
]);

const TEXT_RULES: Array<{
  regex: RegExp;
  severity: 'high' | 'medium' | 'low';
  category: string;
  reason: string;
}> = [
  {
    regex: /\b(account\s+(?:has\s+been\s+|will\s+be\s+)?(?:suspended|blocked|locked|restricted|terminated|frozen))\b/gi,
    severity: 'high',
    category: 'Urgency & Fear',
    reason: 'Threatens account suspension or blocking to rush you into acting.',
  },
  {
    regex: /\b(within\s+\d+\s+(?:hours?|hrs?|minutes?|mins?)|act\s+now|immediately|urgent\s+action|last\s+warning|final\s+notice)\b/gi,
    severity: 'medium',
    category: 'Artificial Urgency',
    reason: 'Pressures you to act quickly without verifying the sender.',
  },
  {
    regex: /\b(today|asap|right\s+now)\b/gi,
    severity: 'low',
    category: 'Weak Urgency',
    reason: "Mild time-pressure cue ('today' / 'ASAP').",
  },
  {
    regex: /\b((?:share|send|provide|enter|confirm|reply\s+with)\s+(?:your\s+|me\s+)?(?:account\s+number|otp|pin|cvv|password))\b/gi,
    severity: 'high',
    category: 'Credential / OTP Theft',
    reason: 'Asks for sensitive OTP, PIN, or CVV—legitimate services never ask for these.',
  },
  {
    regex: /\b((?:update|verify|complete|re-?activate|re-?verification)\s+(?:your\s+)?(?:kyc|pan|aadhaar|bank\s+details|billing|payment\s+info)|requires\s+re-?verification)\b/gi,
    severity: 'high',
    category: 'KYC / Identity Phishing',
    reason: 'Common banking/wallet scam tricking users into entering KYC or card details.',
  },
  {
    regex: /\b(send\s+(?:me\s+)?(?:the\s+)?(?:gift\s+card\s+)?codes?|gift\s+card\s+codes?)\b/gi,
    severity: 'high',
    category: 'Gift Card Code Request',
    reason: 'Asking for gift card codes is a classic, irreversible scam tactic.',
  },
  {
    regex: /\b((?:buy|purchase|get|send|transfer)\s+(?:\d+\s+)?(?:gift\s+cards?|vouchers?|itunes|google\s+play|amazon\s+pay)|(?:send|transfer)\s+(?:me\s+)?(?:rs\.?|inr|₹|\$|usd)\s*[\d,]+|upi\s+(?:id|transfer|payment)|bank\s+transfer|bitcoin|usdt|crypto)\b/gi,
    severity: 'medium',
    category: 'Payment Request',
    reason: 'Requests money, gift cards, vouchers, UPI, bank transfer, or crypto.',
  },
  {
    regex: /\b(your\s+(?:manager|boss|ceo|director)|new\s+number|lost\s+my\s+phone|hi\s+(?:mum|mom|dad)|(?:from|this\s+is)\s+(?:the\s+)?(?:ceo|manager|bank\s+security|customs|fedex|dhl|income\s+tax))\b/gi,
    severity: 'medium',
    category: 'Impersonation',
    reason: 'Claims authority (manager/CEO/bank/govt) or a family member with a new number.',
  },
  {
    regex: /\b(can'?t\s+talk|cannot\s+talk|unable\s+to\s+talk|keep\s+(?:this|it)\s+confidential|don'?t\s+tell\s+anyone|do\s+not\s+tell\s+anyone|between\s+us)\b/gi,
    severity: 'medium',
    category: 'Verification Blocker',
    reason: 'Discourages calling or checking with others to confirm the request.',
  },
  {
    regex: /\b(in\s+a\s+meeting)\b/gi,
    severity: 'low',
    category: 'Meeting Excuse',
    reason: 'Mentions being in a meeting (harmless alone, risky when paired with payment requests).',
  },
  {
    regex: /\b(you\s+(?:have\s+)?won|claim\s+(?:your\s+)?(?:prize|reward|lottery|bonus|refund|cashback)|congratulations!?\s+you)\b/gi,
    severity: 'high',
    category: 'Too-Good-To-Be-True Lure',
    reason: 'Promises unexpected prizes or rewards to steal credentials or money.',
  },
  {
    regex: /(बंद\s*कर\s*दिया\s*जाएगा|खाता.*?(?:बंद|स्थगित)|ओटीपी\s*साझा|OTP\s*साझा|तुरंत\s*अपना\s*OTP)/gi,
    severity: 'high',
    category: 'Hindi Phishing Scam',
    reason: 'Hindi scam pattern threatening account closure or requesting OTP/KYC.',
  },
  {
    regex: /(ಖಾತೆ\s*ಸ್ಥಗಿತಗೊಂಡಿದೆ|OTP\s*ಹಂಚಿಕೊಳ್ಳಿ|ತಕ್ಷಣ\s*ನಿಮ್ಮ\s*OTP|ಬ್ಯಾಂಕ್\s*ಖಾತೆ.*?ಸ್ಥಗಿತ)/gi,
    severity: 'high',
    category: 'Kannada Phishing Scam',
    reason: 'Kannada scam pattern claiming bank suspension or requesting OTP.',
  },
  {
    regex: /\b(band\s+ho\s+jayega|kyc\s+(?:bhar|update\s+maadi)|otp\s+bhej|account\s+block\s+aagide)\b/gi,
    severity: 'high',
    category: 'Regional Scam Lure',
    reason: 'Transliterated Hinglish/Kanglish scam requesting KYC update or OTP.',
  },
];

export function onDeviceAnalyze(text: string): AnalysisResult {
  const startMs = Date.now();
  const clean = text.replace(/[\u200b-\u200f\u202a-\u202e\ufeff]/g, '').normalize('NFKC').trim();
  if (!clean) {
    return {
      verdict: 'safe',
      risk_score: 0,
      attack_type: 'Empty',
      summary: 'Type or paste a message to inspect.',
      recommended_action: 'Waiting for content.',
      highlights: [],
      urls_found: [],
      engine_used: 'on-device-instant',
      latency_ms: 0,
    };
  }

  let score = 0;
  const highlights: HighlightSpan[] = [];
  const urlsFound: string[] = [];
  const lower = clean.toLowerCase();

  const urlRegex = /(https?:\/\/[^\s<>\"'\)\]]+|www\.[^\s<>\"'\)\]]+|\b(?:[a-z0-9-]+\.)+(?:com|net|org|in|xyz|top|tk|ml|ga|cf|gq|example|test|invalid)\/[^\s<>\"'\)\]]+)/gi;
  let urlMatch: RegExpExecArray | null;
  while ((urlMatch = urlRegex.exec(clean)) !== null) {
    const url = urlMatch[0].replace(/[.,;"'>]+$/, '');
    urlsFound.push(url);
    const normalized = url.toLowerCase().startsWith('http') ? url : `http://${url}`;
    try {
      const parsed = new URL(normalized);
      let host = parsed.hostname.toLowerCase();
      try { host = decodeURIComponent(host).toLowerCase(); } catch {}
      const parts = host.split('.');
      const regDomain = parts.length >= 2 ? parts.slice(-2).join('.') : host;
      let urlPts = 0;
      const reasons: string[] = [];
      let category = 'Suspicious Link';
      let severity: 'high' | 'medium' = 'medium';

      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || /^\d{8,10}$/.test(host) || /^0x[0-9a-f]+(\.0x[0-9a-f]+){3}$/i.test(host) || /^0[0-7]+(\.0[0-7]+){3}$/.test(host)) {
        urlPts += 45;
        severity = 'high';
        category = 'Raw/Obfuscated IP URL';
        reasons.push('Uses a raw or obfuscated IP address instead of a legitimate domain.');
      }
      if (/[\u0400-\u04ff]/.test(host) && /[a-z]/i.test(host)) {
        urlPts += 45;
        severity = 'high';
        category = 'Unicode Homoglyph Domain';
        reasons.push('Mixes Cyrillic and Latin characters to spoof a trusted brand.');
      }
      if (URL_SHORTENERS.has(host) || URL_SHORTENERS.has(regDomain)) {
        urlPts += 25;
        category = 'Hidden Shortened URL';
        reasons.push('Shortened link hides the true destination.');
      }
      if (TRUSTED_CLOUD_HOSTS.has(host)) {
        const credWords = ['login', 'password', 'verify', 'kyc', 'otp', 'bank', 'suspend', 'claim'];
        if (credWords.some((w) => lower.includes(w))) {
          urlPts += 40;
          severity = 'high';
          category = 'Abused Cloud Form/Doc';
          reasons.push(`Hosted on ${host}, frequently abused for fake credential/KYC forms.`);
        }
      }
      if (SUSPICIOUS_TLDS.some((tld) => host.endsWith(tld))) {
        urlPts += 25;
        category = 'High-Risk Domain TLD';
        reasons.push('Uses a high-abuse top-level domain common in phishing.');
      }
      const normHost = host.replace(/0/g, 'o').replace(/1/g, 'l').replace(/rn/g, 'm');
      for (const b of BRANDS) {
        if ((host.includes(b) || normHost.includes(b)) && !SAFE_DOMAINS.has(regDomain)) {
          urlPts += 42;
          severity = 'high';
          category = 'Brand Impersonation URL';
          reasons.push(`Impersonates '${b}' using an unofficial or lookalike domain (${host}).`);
          break;
        }
      }
      if (url.includes('@')) {
        urlPts += 35;
        severity = 'high';
        category = 'URL Redirect Trick';
        reasons.push("Uses '@' in the URL to disguise the real destination.");
      }

      if (urlPts > 0) {
        score += urlPts;
        highlights.push({
          text: url,
          start: urlMatch.index,
          end: urlMatch.index + url.length,
          severity,
          category,
          reason: reasons.join(' '),
        });
      }
    } catch {
      // ignore malformed URL
    }
  }

  const safeOtpWarning = /\b(?:do\s+not|don'?t|never)\s+share\b/i.test(clean);
  let urgencyCounted = false;
  for (const rule of TEXT_RULES) {
    rule.regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = rule.regex.exec(clean)) !== null) {
      if (rule.category === 'Credential / OTP Theft' && safeOtpWarning) continue;
      const s = m.index;
      const e = s + m[0].length;
      const overlaps = highlights.some((h) => !(e <= h.start || s >= h.end));
      if (!overlaps) {
        if (rule.category === 'Artificial Urgency') {
          if (urgencyCounted) continue;
          urgencyCounted = true;
        }
        let pts = 20;
        if (rule.category === 'Gift Card Code Request') pts = 70;
        else if (rule.severity === 'high') pts = 35;
        else if (rule.category === 'Weak Urgency' || rule.category === 'Meeting Excuse') pts = 8;

        score += pts;
        highlights.push({
          text: m[0],
          start: s,
          end: e,
          severity: rule.severity,
          category: rule.category,
          reason: rule.reason,
        });
      }
    }
  }

  const cats = highlights.map((h) => h.category);
  const hasPayOrCred = cats.some((c) =>
    ['Payment Request', 'Gift Card Code Request', 'Credential / OTP Theft', 'KYC / Identity Phishing'].includes(c)
  );
  const hasSocial = cats.some((c) =>
    ['Impersonation', 'Verification Blocker', 'Meeting Excuse', 'Urgency & Fear', 'Artificial Urgency', 'Weak Urgency'].includes(c)
  );
  if (hasPayOrCred && hasSocial) {
    score = Math.max(score, 78);
  }

  score = Math.min(100, score);
  highlights.sort((a, b) => a.start - b.start);

  const uniqueSignals = Array.from(new Set(highlights.map((h) => h.category)));
  const signalList = uniqueSignals.join(', ');

  let verdict: Verdict = 'safe';
  let summary = 'No known warning signs found.';
  let recommended_action = 'Always stay alert for unexpected requests, even when no known warning signs are found.';

  if (score >= 60) {
    verdict = 'phishing';
    summary = `High-risk signals detected: ${signalList}.`;
    recommended_action = 'Do NOT pay, send codes, click links, or share OTP/PIN. Verify independently via a known number.';
  } else if (score >= 25) {
    verdict = 'suspicious';
    summary = `Warning signs detected: ${signalList}.`;
    recommended_action = 'Verify independently using the official app or a trusted channel before acting.';
  } else if (uniqueSignals.length > 0) {
    summary = `Low-risk signals only (${signalList}); no strong scam combination detected.`;
  }

  return {
    verdict,
    risk_score: score,
    attack_type: highlights[0]?.category ?? 'No Known Warning Signs',
    summary,
    recommended_action,
    highlights,
    urls_found: urlsFound,
    engine_used: 'on-device-instant',
    latency_ms: Date.now() - startMs,
  };
}

export async function analyzeWithBackendOrLocal(
  text: string,
  channel: Channel,
  backendUrl: string,
  apiKey?: string
): Promise<AnalysisResult> {
  const cleanUrl = backendUrl.trim().replace(/\/+$/, '');
  if (cleanUrl) {
    try {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3500);
      const res = await fetch(`${cleanUrl}/api/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          text,
          channel,
          use_llm: Boolean(apiKey),
          api_key: apiKey || undefined,
        }),
        signal: controller.signal,
      });
      clearTimeout(timer);
      if (res.ok) {
        return (await res.json()) as AnalysisResult;
      }
    } catch {
      // Fall back seamlessly to on-device instant analyzer
    }
  }
  return onDeviceAnalyze(text);
}

export interface ScreenshotAnalysisResult extends AnalysisResult {
  extracted_text: string;
}

async function runBrowserOcr(dataUrl: string): Promise<string> {
  if (typeof window === 'undefined') return '';
  const w = window as any;
  if (!w.Tesseract) {
    await new Promise<void>((resolve, reject) => {
      const script = document.createElement('script');
      script.src = 'https://cdn.jsdelivr.net/npm/tesseract.js@5/dist/tesseract.min.js';
      script.onload = () => resolve();
      script.onerror = () => reject(new Error('Failed to load OCR engine'));
      document.head.appendChild(script);
    });
  }
  const result = await w.Tesseract.recognize(dataUrl, 'eng');
  return (result?.data?.text || '').trim();
}

export async function analyzeScreenshot(
  dataUrl: string,
  mimeType: string,
  channel: Channel,
  backendUrl: string,
  apiKey?: string
): Promise<ScreenshotAnalysisResult> {
  const cleanUrl = backendUrl.trim().replace(/\/+$/, '');
  if (cleanUrl) {
    try {
      const res = await fetch(`${cleanUrl}/api/analyze-image`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          image_base64: dataUrl,
          mime_type: mimeType,
          channel,
          api_key: apiKey || undefined,
        }),
      });
      if (res.ok) {
        const data = await res.json();
        if (!data.needs_client_ocr && data.extracted_text) {
          return data as ScreenshotAnalysisResult;
        }
      }
    } catch {
      // Fall through to browser OCR
    }
  }

  const extracted = await runBrowserOcr(dataUrl);
  if (!extracted) {
    return {
      extracted_text: '',
      verdict: 'suspicious',
      risk_score: 0,
      attack_type: 'No Text Found',
      summary: 'Could not read text from this screenshot. Try a clearer crop or paste the text directly.',
      recommended_action: 'Crop closer to the message or copy-paste the text.',
      highlights: [],
      urls_found: [],
      engine_used: 'browser-ocr',
      latency_ms: 0,
    };
  }
  const analysis = await analyzeWithBackendOrLocal(extracted, channel, backendUrl, apiKey);
  return {
    ...analysis,
    extracted_text: extracted,
    engine_used: `${analysis.engine_used} + browser-ocr`,
  };
}

export const DEMO_MESSAGES: Array<{ channel: Channel; sender: string; text: string }> = [
  {
    channel: 'sms',
    sender: 'HDFC-ALERT',
    text: 'URGENT: Your HDFC bank account has been suspended due to incomplete KYC. Update PAN immediately within 24 hours at http://hdfc-kyc-update.xyz/verify or your balance will be frozen.',
  },
  {
    channel: 'email',
    sender: 'security@paypaI-support.tk',
    text: 'Final Notice: Unusual sign-in detected. Confirm your password and billing info now via https://docs.google.com/forms/d/e/fake-paypal-login to avoid account termination.',
  },
  {
    channel: 'whatsapp',
    sender: '+91 98XXX XXXXX',
    text: 'Congratulations! You have won a Rs. 25,000 Amazon cashback reward. Click https://bit.ly/claim-prize-now and share your OTP to receive instant UPI transfer.',
  },
  {
    channel: 'sms',
    sender: 'VM-AMAZON',
    text: 'Your Amazon order #402-8819201 has been shipped and will arrive tomorrow by 8 PM. Track it anytime in the Amazon app.',
  },
];
