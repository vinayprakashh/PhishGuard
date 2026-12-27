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
  severity: 'high' | 'medium';
  category: string;
  reason: string;
}> = [
  {
    regex: /\b(account\s+(?:has\s+been\s+)?(?:suspended|blocked|locked|restricted|terminated|frozen))\b/gi,
    severity: 'high',
    category: 'Urgency & Fear',
    reason: 'Creates false panic about account suspension to rush you into clicking.',
  },
  {
    regex: /\b(within\s+\d+\s+(?:hours?|hrs?|minutes?|mins?)|act\s+now|immediately|urgent\s+action|last\s+warning|final\s+notice)\b/gi,
    severity: 'medium',
    category: 'Artificial Urgency',
    reason: 'Pressures you to act quickly without verifying the sender.',
  },
  {
    regex: /\b(share\s+(?:your\s+)?(?:otp|pin|cvv|password))\b/gi,
    severity: 'high',
    category: 'Credential / OTP Theft',
    reason: 'Asks for sensitive OTP, PIN, or CVV—legitimate services never ask for these.',
  },
  {
    regex: /\b((?:update|verify|complete|re-?activate)\s+(?:your\s+)?(?:kyc|pan|aadhaar|bank\s+details|billing|payment\s+info))\b/gi,
    severity: 'high',
    category: 'KYC / Identity Phishing',
    reason: 'Common banking/wallet scam tricking users into entering KYC or card details.',
  },
  {
    regex: /\b(you\s+(?:have\s+)?won|claim\s+(?:your\s+)?(?:prize|reward|lottery|bonus|refund|cashback)|congratulations!?\s+you)\b/gi,
    severity: 'high',
    category: 'Too-Good-To-Be-True Lure',
    reason: 'Promises unexpected prizes or rewards to steal credentials or money.',
  },
];

export function onDeviceAnalyze(text: string): AnalysisResult {
  const startMs = Date.now();
  const clean = text.trim();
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

  const urlRegex = /(https?:\/\/[^\s<>\"'\)\]]+|www\.[^\s<>\"'\)\]]+)/gi;
  let urlMatch: RegExpExecArray | null;
  while ((urlMatch = urlRegex.exec(clean)) !== null) {
    const url = urlMatch[0];
    urlsFound.push(url);
    const normalized = url.toLowerCase().startsWith('http') ? url : `http://${url}`;
    try {
      const parsed = new URL(normalized);
      const host = parsed.hostname.toLowerCase();
      const parts = host.split('.');
      const regDomain = parts.length >= 2 ? parts.slice(-2).join('.') : host;
      let urlPts = 0;
      const reasons: string[] = [];
      let category = 'Suspicious Link';
      let severity: 'high' | 'medium' = 'medium';

      if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
        urlPts += 45;
        severity = 'high';
        category = 'Raw IP URL';
        reasons.push('Uses a raw IP address instead of a legitimate domain.');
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
      for (const b of BRANDS) {
        if (host.includes(b) && !SAFE_DOMAINS.has(regDomain)) {
          urlPts += 40;
          severity = 'high';
          category = 'Brand Impersonation URL';
          reasons.push(`Mentions '${b}' inside an unofficial domain (${host}).`);
          break;
        }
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

  for (const rule of TEXT_RULES) {
    rule.regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = rule.regex.exec(clean)) !== null) {
      const s = m.index;
      const e = s + m[0].length;
      const overlaps = highlights.some((h) => !(e <= h.start || s >= h.end));
      if (!overlaps) {
        score += rule.severity === 'high' ? 35 : 20;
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

  score = Math.min(100, score);
  highlights.sort((a, b) => a.start - b.start);

  let verdict: Verdict = 'safe';
  let summary = 'No phishing links or social engineering tricks detected.';
  let recommended_action = 'Looks safe, though always verify unexpected requests.';

  if (score >= 60) {
    verdict = 'phishing';
    summary = `High-risk ${highlights[0]?.category.toLowerCase() ?? 'phishing'} detected in this message.`;
    recommended_action = 'Do NOT tap the link or share OTP/PIN. Block this sender immediately.';
  } else if (score >= 25) {
    verdict = 'suspicious';
    summary = `Suspicious ${highlights[0]?.category.toLowerCase() ?? 'pattern'} found. Proceed with caution.`;
    recommended_action = 'Verify independently using the official app before taking action.';
  }

  return {
    verdict,
    risk_score: score,
    attack_type: highlights[0]?.category ?? 'Safe',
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
