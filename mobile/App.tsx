import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Image,
  Platform,
  SafeAreaView,
  ScrollView,
  StatusBar,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';
import { FloatingAlertBanner } from './src/components/FloatingAlertBanner';
import { HighlightedText } from './src/components/HighlightedText';
import { RiskGauge } from './src/components/RiskGauge';
import {
  analyzeScreenshot,
  analyzeWithBackendOrLocal,
  DEMO_MESSAGES,
  onDeviceAnalyze,
} from './src/detectorClient';
import { AnalysisResult, Channel, FeedItem } from './src/types';

type Tab = 'scanner' | 'guard' | 'history' | 'setup';

function getDefaultBackendUrl(): string {
  if (typeof window !== 'undefined' && window.location) {
    const host = window.location.hostname;
    if (host && host !== 'localhost' && host !== '127.0.0.1') {
      return window.location.origin;
    }
  }
  return 'http://localhost:8000';
}

export default function App() {
  const [activeTab, setActiveTab] = useState<Tab>('scanner');
  const [guardEnabled, setGuardEnabled] = useState(true);
  const [backendUrl, setBackendUrl] = useState(getDefaultBackendUrl);
  const [geminiKey, setGeminiKey] = useState('');
  const [installPromptEvent, setInstallPromptEvent] = useState<any>(null);

  const [feed, setFeed] = useState<FeedItem[]>(() =>
    DEMO_MESSAGES.map((m, i) => ({
      id: `init-${i}`,
      channel: m.channel,
      sender: m.sender,
      text: m.text,
      timestamp: 'Just now',
      analysis: onDeviceAnalyze(m.text),
    }))
  );

  const [activeAlert, setActiveAlert] = useState<FeedItem | null>(null);
  const [scannerText, setScannerText] = useState(DEMO_MESSAGES[0].text);
  const [scannerChannel, setScannerChannel] = useState<Channel>('sms');
  const [scannerResult, setScannerResult] = useState<AnalysisResult>(() =>
    onDeviceAnalyze(DEMO_MESSAGES[0].text)
  );
  const [screenshotPreview, setScreenshotPreview] = useState<string | null>(null);
  const [scanningImage, setScanningImage] = useState(false);
  const [historyFilter, setHistoryFilter] = useState<'all' | 'phishing' | 'suspicious' | 'safe'>('all');
  const fileInputRef = useRef<any>(null);

  // Register PWA service worker, manifest link, and capture Android/Chrome install prompt
  useEffect(() => {
    if (typeof window === 'undefined' || typeof document === 'undefined') return;
    document.title = 'VerifyPoint — Phishing & Scam Detector';
    if (!document.querySelector('link[rel="manifest"]')) {
      const link = document.createElement('link');
      link.rel = 'manifest';
      link.href = '/manifest.json';
      document.head.appendChild(link);
    }
    if ('serviceWorker' in navigator) {
      navigator.serviceWorker.register('/sw.js').catch(() => {});
    }
    const handler = (e: any) => {
      e.preventDefault();
      setInstallPromptEvent(e);
    };
    window.addEventListener('beforeinstallprompt', handler);
    return () => window.removeEventListener('beforeinstallprompt', handler);
  }, []);

  // Global Ctrl+V screenshot paste support on Web
  useEffect(() => {
    if (Platform.OS !== 'web' || typeof window === 'undefined') return;
    const onPaste = (e: ClipboardEvent) => {
      const items = e.clipboardData?.items;
      if (!items) return;
      for (let i = 0; i < items.length; i++) {
        if (items[i].type.startsWith('image/')) {
          const file = items[i].getAsFile();
          if (file) {
            e.preventDefault();
            handleImageFile(file);
            setActiveTab('scanner');
            break;
          }
        }
      }
    };
    window.addEventListener('paste', onPaste);
    return () => window.removeEventListener('paste', onPaste);
  }, [backendUrl, geminiKey, scannerChannel]);

  const handleImageFile = (file: File) => {
    const reader = new FileReader();
    reader.onload = async () => {
      const dataUrl = reader.result as string;
      setScreenshotPreview(dataUrl);
      setScanningImage(true);
      try {
        const res = await analyzeScreenshot(
          dataUrl,
          file.type || 'image/png',
          scannerChannel,
          backendUrl,
          geminiKey
        );
        if (res.extracted_text) {
          setScannerText(res.extracted_text);
        }
        setScannerResult(res);
      } finally {
        setScanningImage(false);
      }
    };
    reader.readAsDataURL(file);
  };

  const triggerPwaInstall = async () => {
    if (!installPromptEvent) return;
    installPromptEvent.prompt();
    await installPromptEvent.userChoice;
    setInstallPromptEvent(null);
  };

  // Real-time Grammarly-style debounced scanning as the user types/pastes text
  useEffect(() => {
    if (scanningImage) return;
    const timer = setTimeout(async () => {
      const res = await analyzeWithBackendOrLocal(
        scannerText,
        scannerChannel,
        backendUrl,
        geminiKey
      );
      setScannerResult(res);
    }, 260);
    return () => clearTimeout(timer);
  }, [scannerText, scannerChannel, backendUrl, geminiKey, scanningImage]);

  const simulateIncoming = async (sampleIdx: number) => {
    const sample = DEMO_MESSAGES[sampleIdx];
    const analysis = await analyzeWithBackendOrLocal(
      sample.text,
      sample.channel,
      backendUrl,
      geminiKey
    );
    const newItem: FeedItem = {
      id: `msg-${Date.now()}`,
      channel: sample.channel,
      sender: sample.sender,
      text: sample.text,
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      analysis,
    };
    setFeed((prev) => [newItem, ...prev]);
    if (guardEnabled && analysis.verdict !== 'safe') {
      setActiveAlert(newItem);
    }
  };

  const stats = useMemo(() => {
    const phishing = feed.filter((f) => f.analysis.verdict === 'phishing').length;
    const suspicious = feed.filter((f) => f.analysis.verdict === 'suspicious').length;
    const safe = feed.filter((f) => f.analysis.verdict === 'safe').length;
    return { phishing, suspicious, safe };
  }, [feed]);

  const filteredFeed = useMemo(() => {
    if (historyFilter === 'all') return feed;
    return feed.filter((f) => f.analysis.verdict === historyFilter);
  }, [feed, historyFilter]);

  const verdictBadgeStyle = (verdict: AnalysisResult['verdict']) => {
    if (verdict === 'phishing') return { bg: '#FEE2E2', fg: '#B91C1C', label: 'PHISHING' };
    if (verdict === 'suspicious') return { bg: '#FEF3C7', fg: '#B45309', label: 'SUSPICIOUS' };
    return { bg: '#DCFCE7', fg: '#15803D', label: 'SAFE' };
  };

  return (
    <SafeAreaView style={styles.root}>
      <StatusBar barStyle="dark-content" />

      {/* Top Header */}
      <View style={styles.header}>
        <View style={styles.headerInner}>
          <View style={styles.brandRow}>
            <View style={styles.logoBadge}>
              <Text style={styles.logoText}>VP</Text>
            </View>
            <View>
              <Text style={styles.brandTitle}>VerifyPoint</Text>
              <Text style={styles.brandSub}>Instant Screenshot & Message Phishing Shield</Text>
            </View>
          </View>
          <View style={styles.shieldToggle}>
            <Text style={[styles.shieldLabel, guardEnabled ? styles.onText : styles.offText]}>
              {guardEnabled ? 'SHIELD ON' : 'PAUSED'}
            </Text>
            <Switch
              value={guardEnabled}
              onValueChange={setGuardEnabled}
              trackColor={{ false: '#CBD5E1', true: '#4F46E5' }}
            />
          </View>
        </View>
      </View>

      {/* Grammarly-style Floating Heads-Up Alert */}
      {guardEnabled && (
        <View style={styles.centeredWrap}>
          <FloatingAlertBanner
            item={activeAlert}
            onInspect={(item) => {
              setScannerText(item.text);
              setScannerChannel(item.channel);
              setActiveTab('scanner');
              setActiveAlert(null);
            }}
            onDismiss={() => setActiveAlert(null)}
          />
        </View>
      )}

      {/* Main Content */}
      <ScrollView style={styles.content} contentContainerStyle={styles.contentPad}>
        <View style={styles.centeredWrap}>
          {activeTab === 'scanner' && (
            <View>
              {/* Screenshot Paste & Upload Card */}
              <View style={styles.card}>
                <View style={styles.msgHeader}>
                  <Text style={styles.sectionTitle}>Paste Screenshot or Message</Text>
                  <View style={styles.channelRow}>
                    {(['sms', 'email', 'whatsapp', 'url'] as Channel[]).map((ch) => (
                      <TouchableOpacity
                        key={ch}
                        onPress={() => setScannerChannel(ch)}
                        style={[
                          styles.channelChip,
                          scannerChannel === ch && styles.channelChipActive,
                        ]}
                      >
                        <Text
                          style={[
                            styles.channelChipText,
                            scannerChannel === ch && styles.channelChipTextActive,
                          ]}
                        >
                          {ch.toUpperCase()}
                        </Text>
                      </TouchableOpacity>
                    ))}
                  </View>
                </View>

                {Platform.OS === 'web' && (
                  <View style={styles.dropzone}>
                    <input
                      ref={fileInputRef}
                      type="file"
                      accept="image/*"
                      style={{ display: 'none' }}
                      onChange={(e: any) => {
                        const file = e.target.files?.[0];
                        if (file) handleImageFile(file);
                      }}
                    />
                    <Text style={styles.dropTitle}>
                      {scanningImage
                        ? 'Scanning screenshot for phishing tricks...'
                        : 'Press Ctrl+V to paste a screenshot, or upload an image'}
                    </Text>
                    <TouchableOpacity
                      style={styles.uploadBtn}
                      onPress={() => fileInputRef.current?.click()}
                    >
                      <Text style={styles.uploadBtnText}>Choose Screenshot</Text>
                    </TouchableOpacity>
                    {screenshotPreview && (
                      <View style={styles.previewRow}>
                        <Image
                          source={{ uri: screenshotPreview }}
                          style={styles.previewImg}
                          resizeMode="contain"
                        />
                        <TouchableOpacity
                          onPress={() => setScreenshotPreview(null)}
                          style={styles.clearBtn}
                        >
                          <Text style={styles.clearBtnText}>Remove Image</Text>
                        </TouchableOpacity>
                      </View>
                    )}
                  </View>
                )}

                <TextInput
                  style={styles.textArea}
                  multiline
                  placeholder="Paste any copied SMS, email, WhatsApp message, or URL here..."
                  value={scannerText}
                  onChangeText={setScannerText}
                />

                {/* Quick Samples */}
                <View style={styles.sampleStrip}>
                  <Text style={styles.sampleLabel}>Try sample:</Text>
                  {DEMO_MESSAGES.map((m, idx) => (
                    <TouchableOpacity
                      key={idx}
                      style={styles.sampleChip}
                      onPress={() => {
                        setScreenshotPreview(null);
                        setScannerChannel(m.channel);
                        setScannerText(m.text);
                      }}
                    >
                      <Text style={styles.sampleChipText}>
                        {m.channel.toUpperCase()} {idx === 3 ? '(Safe)' : '(Scam)'}
                      </Text>
                    </TouchableOpacity>
                  ))}
                  <TouchableOpacity
                    onPress={() => {
                      setScannerText('');
                      setScreenshotPreview(null);
                    }}
                    style={styles.clearBtn}
                  >
                    <Text style={styles.clearBtnText}>Clear</Text>
                  </TouchableOpacity>
                </View>
              </View>

              {/* Phishing Score Gauge + Grammarly Highlights */}
              <View style={styles.card}>
                <RiskGauge
                  score={scannerResult.risk_score}
                  verdict={scannerResult.verdict}
                  attackType={scannerResult.attack_type}
                />

                <Text style={styles.subHeading}>Highlighted Tricks (tap any underline)</Text>
                <HighlightedText text={scannerText} highlights={scannerResult.highlights} />

                <View style={styles.actionBox}>
                  <Text style={styles.actionTitle}>VerifyPoint Advice</Text>
                  <Text style={styles.actionBody}>{scannerResult.summary}</Text>
                  <Text style={styles.actionNext}>{scannerResult.recommended_action}</Text>
                  <Text style={styles.latencyText}>
                    Engine: {scannerResult.engine_used} · {scannerResult.latency_ms}ms
                  </Text>
                </View>
              </View>
            </View>
          )}

          {activeTab === 'guard' && (
            <View>
              <View style={styles.statsRow}>
                <View style={[styles.statBox, { backgroundColor: '#FEF2F2' }]}>
                  <Text style={[styles.statNum, { color: '#DC2626' }]}>{stats.phishing}</Text>
                  <Text style={styles.statLabel}>Phishing</Text>
                </View>
                <View style={[styles.statBox, { backgroundColor: '#FFFBEB' }]}>
                  <Text style={[styles.statNum, { color: '#D97706' }]}>{stats.suspicious}</Text>
                  <Text style={styles.statLabel}>Suspicious</Text>
                </View>
                <View style={[styles.statBox, { backgroundColor: '#F0FDF4' }]}>
                  <Text style={[styles.statNum, { color: '#16A34A' }]}>{stats.safe}</Text>
                  <Text style={styles.statLabel}>Safe</Text>
                </View>
              </View>

              <View style={styles.card}>
                <Text style={styles.sectionTitle}>Simulate Live Notification Alert</Text>
                <Text style={styles.helperText}>
                  Trigger a simulated incoming SMS, Email, or WhatsApp message to preview VerifyPoint's instant heads-up alert:
                </Text>
                <View style={styles.chipRow}>
                  <TouchableOpacity style={styles.simBtn} onPress={() => simulateIncoming(0)}>
                    <Text style={styles.simBtnText}>+ Bank KYC SMS</Text>
                  </TouchableOpacity>
                  <TouchableOpacity style={styles.simBtn} onPress={() => simulateIncoming(1)}>
                    <Text style={styles.simBtnText}>+ Fake PayPal Email</Text>
                  </TouchableOpacity>
                  <TouchableOpacity style={styles.simBtn} onPress={() => simulateIncoming(2)}>
                    <Text style={styles.simBtnText}>+ WhatsApp OTP Scam</Text>
                  </TouchableOpacity>
                  <TouchableOpacity style={[styles.simBtn, styles.simSafe]} onPress={() => simulateIncoming(3)}>
                    <Text style={[styles.simBtnText, { color: '#15803D' }]}>+ Safe Delivery SMS</Text>
                  </TouchableOpacity>
                </View>
              </View>

              <Text style={styles.sectionHeader}>Recent Protected Messages</Text>
              {feed.map((item) => {
                const badge = verdictBadgeStyle(item.analysis.verdict);
                return (
                  <View key={item.id} style={styles.card}>
                    <View style={styles.msgHeader}>
                      <Text style={styles.senderText}>
                        [{item.channel.toUpperCase()}] {item.sender}
                      </Text>
                      <View style={[styles.badge, { backgroundColor: badge.bg }]}>
                        <Text style={[styles.badgeText, { color: badge.fg }]}>
                          {badge.label} · {item.analysis.risk_score}/100
                        </Text>
                      </View>
                    </View>
                    <HighlightedText text={item.text} highlights={item.analysis.highlights} />
                    <Text style={styles.summaryFoot}>{item.analysis.summary}</Text>
                  </View>
                );
              })}
            </View>
          )}

          {activeTab === 'history' && (
            <View>
              <View style={styles.channelRow}>
                {(['all', 'phishing', 'suspicious', 'safe'] as const).map((f) => (
                  <TouchableOpacity
                    key={f}
                    onPress={() => setHistoryFilter(f)}
                    style={[styles.channelChip, historyFilter === f && styles.channelChipActive]}
                  >
                    <Text
                      style={[
                        styles.channelChipText,
                        historyFilter === f && styles.channelChipTextActive,
                      ]}
                    >
                      {f.toUpperCase()}
                    </Text>
                  </TouchableOpacity>
                ))}
              </View>

              {filteredFeed.map((item) => {
                const badge = verdictBadgeStyle(item.analysis.verdict);
                return (
                  <TouchableOpacity
                    key={item.id}
                    style={styles.card}
                    onPress={() => {
                      setScannerText(item.text);
                      setScannerChannel(item.channel);
                      setActiveTab('scanner');
                    }}
                  >
                    <View style={styles.msgHeader}>
                      <Text style={styles.senderText}>
                        {item.channel.toUpperCase()} · {item.sender}
                      </Text>
                      <View style={[styles.badge, { backgroundColor: badge.bg }]}>
                        <Text style={[styles.badgeText, { color: badge.fg }]}>
                          {badge.label} ({item.analysis.risk_score}/100)
                        </Text>
                      </View>
                    </View>
                    <Text style={styles.historySnippet} numberOfLines={2}>
                      {item.text}
                    </Text>
                  </TouchableOpacity>
                );
              })}
            </View>
          )}

          {activeTab === 'setup' && (
            <View>
              <View style={styles.card}>
                <Text style={styles.sectionTitle}>Install VerifyPoint on Mobile (PWA)</Text>
                <Text style={styles.helperText}>
                  Install VerifyPoint directly from your mobile browser:{'\n'}
                  • Android (Chrome): Tap ⋮ → "Install app" or "Add to Home screen".{'\n'}
                  • iPhone (Safari): Tap Share → "Add to Home Screen".
                </Text>
                {installPromptEvent && (
                  <TouchableOpacity style={styles.installBtn} onPress={triggerPwaInstall}>
                    <Text style={styles.installBtnText}>Install VerifyPoint App Now</Text>
                  </TouchableOpacity>
                )}
              </View>

              <View style={styles.card}>
                <Text style={styles.sectionTitle}>Detection Backend & Gemini AI</Text>
                <Text style={styles.helperText}>
                  VerifyPoint combines an instant offline analyzer with your FastAPI + Gemini Zero-Shot & Vision backend.
                </Text>
                <Text style={styles.inputLabel}>Backend API URL</Text>
                <TextInput
                  style={styles.input}
                  value={backendUrl}
                  onChangeText={setBackendUrl}
                  placeholder="https://your-app.vercel.app"
                />
                <Text style={styles.inputLabel}>Optional Gemini API Key (enables Vision OCR + LLM)</Text>
                <TextInput
                  style={styles.input}
                  value={geminiKey}
                  onChangeText={setGeminiKey}
                  placeholder="AIza..."
                  secureTextEntry
                />
              </View>
            </View>
          )}
        </View>
      </ScrollView>

      {/* Bottom Tab Bar */}
      <View style={styles.tabBar}>
        <View style={styles.tabBarInner}>
          {(
            [
              { key: 'scanner', label: 'Scan Text / Shot' },
              { key: 'guard', label: 'Live Guard' },
              { key: 'history', label: 'History' },
              { key: 'setup', label: 'Install & Setup' },
            ] as Array<{ key: Tab; label: string }>
          ).map((t) => (
            <TouchableOpacity
              key={t.key}
              style={styles.tabItem}
              onPress={() => setActiveTab(t.key)}
            >
              <Text style={[styles.tabText, activeTab === t.key && styles.tabTextActive]}>
                {t.label}
              </Text>
              {activeTab === t.key && <View style={styles.tabIndicator} />}
            </TouchableOpacity>
          ))}
        </View>
      </View>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: '#F1F5F9' },
  centeredWrap: { width: '100%', maxWidth: 820, alignSelf: 'center' },
  header: {
    backgroundColor: '#FFFFFF',
    borderBottomWidth: 1,
    borderBottomColor: '#E2E8F0',
    paddingVertical: 12,
    paddingHorizontal: 16,
  },
  headerInner: {
    width: '100%',
    maxWidth: 820,
    alignSelf: 'center',
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  brandRow: { flexDirection: 'row', alignItems: 'center', gap: 10 },
  logoBadge: {
    width: 38,
    height: 38,
    borderRadius: 10,
    backgroundColor: '#4F46E5',
    alignItems: 'center',
    justifyContent: 'center',
  },
  logoText: { color: '#FFFFFF', fontWeight: '900', fontSize: 15 },
  brandTitle: { fontSize: 20, fontWeight: '800', color: '#0F172A' },
  brandSub: { fontSize: 12, color: '#64748B', marginTop: 1 },
  shieldToggle: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  shieldLabel: { fontSize: 11, fontWeight: '800', letterSpacing: 0.5 },
  onText: { color: '#4F46E5' },
  offText: { color: '#64748B' },
  content: { flex: 1 },
  contentPad: { padding: 16, paddingBottom: 36 },
  statsRow: { flexDirection: 'row', gap: 10, marginBottom: 14 },
  statBox: {
    flex: 1,
    padding: 12,
    borderRadius: 12,
    alignItems: 'center',
    borderWidth: 1,
    borderColor: '#E2E8F0',
  },
  statNum: { fontSize: 22, fontWeight: '800' },
  statLabel: { fontSize: 12, color: '#475569', fontWeight: '600', marginTop: 2 },
  card: {
    backgroundColor: '#FFFFFF',
    borderRadius: 16,
    padding: 16,
    marginBottom: 14,
    borderWidth: 1,
    borderColor: '#E2E8F0',
    shadowColor: '#0F172A',
    shadowOffset: { width: 0, height: 2 },
    shadowOpacity: 0.04,
    shadowRadius: 6,
    elevation: 2,
  },
  sectionTitle: { fontSize: 16, fontWeight: '800', color: '#0F172A', marginBottom: 6 },
  subHeading: { fontSize: 12, fontWeight: '700', color: '#64748B', textTransform: 'uppercase', marginBottom: 6 },
  sectionHeader: {
    fontSize: 13,
    fontWeight: '800',
    color: '#475569',
    marginTop: 4,
    marginBottom: 8,
    textTransform: 'uppercase',
    letterSpacing: 0.5,
  },
  helperText: { fontSize: 13, color: '#475569', lineHeight: 19, marginBottom: 10 },
  dropzone: {
    borderWidth: 1.5,
    borderStyle: 'dashed',
    borderColor: '#818CF8',
    backgroundColor: '#EEF2FF',
    borderRadius: 12,
    padding: 14,
    alignItems: 'center',
    marginBottom: 12,
  },
  dropTitle: { fontSize: 13, fontWeight: '600', color: '#312E81', textAlign: 'center', marginBottom: 8 },
  uploadBtn: {
    backgroundColor: '#4F46E5',
    paddingHorizontal: 14,
    paddingVertical: 8,
    borderRadius: 8,
  },
  uploadBtnText: { color: '#FFFFFF', fontSize: 12, fontWeight: '700' },
  previewRow: { marginTop: 10, alignItems: 'center', gap: 6 },
  previewImg: { width: 220, height: 120, borderRadius: 8, borderWidth: 1, borderColor: '#CBD5E1' },
  chipRow: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  simBtn: {
    backgroundColor: '#EEF2FF',
    borderColor: '#C7D2FE',
    borderWidth: 1,
    paddingHorizontal: 11,
    paddingVertical: 8,
    borderRadius: 8,
  },
  simSafe: { backgroundColor: '#F0FDF4', borderColor: '#BBF7D0' },
  simBtnText: { fontSize: 12, fontWeight: '700', color: '#4338CA' },
  msgHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    flexWrap: 'wrap',
    gap: 8,
    marginBottom: 8,
  },
  senderText: { fontSize: 13, fontWeight: '700', color: '#334155', flex: 1 },
  badge: { paddingHorizontal: 9, paddingVertical: 4, borderRadius: 999 },
  badgeText: { fontSize: 11, fontWeight: '800' },
  summaryFoot: { fontSize: 12, color: '#64748B', marginTop: 10, fontStyle: 'italic' },
  channelRow: { flexDirection: 'row', flexWrap: 'wrap', gap: 6 },
  channelChip: {
    paddingHorizontal: 11,
    paddingVertical: 5,
    borderRadius: 999,
    backgroundColor: '#E2E8F0',
  },
  channelChipActive: { backgroundColor: '#4F46E5' },
  channelChipText: { fontSize: 11, fontWeight: '700', color: '#475569' },
  channelChipTextActive: { color: '#FFFFFF' },
  textArea: {
    minHeight: 110,
    borderWidth: 1,
    borderColor: '#CBD5E1',
    borderRadius: 12,
    padding: 12,
    fontSize: 14,
    color: '#0F172A',
    backgroundColor: '#F8FAFC',
    textAlignVertical: 'top',
  },
  sampleStrip: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    alignItems: 'center',
    gap: 6,
    marginTop: 10,
  },
  sampleLabel: { fontSize: 12, fontWeight: '700', color: '#64748B' },
  sampleChip: {
    backgroundColor: '#F1F5F9',
    paddingHorizontal: 8,
    paddingVertical: 4,
    borderRadius: 6,
    borderWidth: 1,
    borderColor: '#CBD5E1',
  },
  sampleChipText: { fontSize: 11, fontWeight: '700', color: '#334155' },
  clearBtn: { paddingVertical: 4, paddingHorizontal: 8, marginLeft: 'auto' },
  clearBtnText: { color: '#EF4444', fontSize: 12, fontWeight: '700' },
  latencyText: { fontSize: 11, color: '#64748B', marginTop: 6 },
  actionBox: {
    marginTop: 14,
    padding: 12,
    borderRadius: 10,
    backgroundColor: '#F8FAFC',
    borderWidth: 1,
    borderColor: '#E2E8F0',
  },
  actionTitle: { fontSize: 11, fontWeight: '800', color: '#475569', textTransform: 'uppercase' },
  actionBody: { fontSize: 13, color: '#0F172A', fontWeight: '600', marginTop: 3, lineHeight: 18 },
  actionNext: { fontSize: 13, color: '#334155', marginTop: 4, lineHeight: 18 },
  historySnippet: { fontSize: 13, color: '#475569', lineHeight: 18 },
  inputLabel: { fontSize: 12, fontWeight: '700', color: '#334155', marginTop: 8, marginBottom: 4 },
  input: {
    borderWidth: 1,
    borderColor: '#CBD5E1',
    borderRadius: 8,
    paddingHorizontal: 12,
    paddingVertical: 9,
    fontSize: 14,
    backgroundColor: '#F8FAFC',
  },
  installBtn: {
    backgroundColor: '#4F46E5',
    paddingVertical: 11,
    paddingHorizontal: 16,
    borderRadius: 10,
    alignItems: 'center',
    marginTop: 4,
  },
  installBtnText: { color: '#FFFFFF', fontSize: 13, fontWeight: '800' },
  tabBar: {
    backgroundColor: '#FFFFFF',
    borderTopWidth: 1,
    borderTopColor: '#E2E8F0',
    paddingVertical: 8,
  },
  tabBarInner: {
    width: '100%',
    maxWidth: 820,
    alignSelf: 'center',
    flexDirection: 'row',
  },
  tabItem: { flex: 1, alignItems: 'center', paddingVertical: 4 },
  tabText: { fontSize: 12, fontWeight: '600', color: '#64748B' },
  tabTextActive: { color: '#4F46E5', fontWeight: '800' },
  tabIndicator: {
    marginTop: 4,
    width: 24,
    height: 3,
    borderRadius: 2,
    backgroundColor: '#4F46E5',
  },
});
