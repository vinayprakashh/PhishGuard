export type Channel = 'sms' | 'email' | 'whatsapp' | 'url';
export type Verdict = 'safe' | 'suspicious' | 'phishing';

export interface HighlightSpan {
  text: string;
  start: number;
  end: number;
  severity: 'high' | 'medium' | 'low';
  category: string;
  reason: string;
}

export interface AnalysisResult {
  verdict: Verdict;
  risk_score: number;
  attack_type: string;
  summary: string;
  recommended_action: string;
  highlights: HighlightSpan[];
  urls_found: string[];
  engine_used: string;
  latency_ms: number;
}

export interface FeedItem {
  id: string;
  channel: Channel;
  sender: string;
  text: string;
  timestamp: string;
  analysis: AnalysisResult;
}
