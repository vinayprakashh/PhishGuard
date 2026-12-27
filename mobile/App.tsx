import React, { useEffect, useMemo, useState } from 'react';
import {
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
import {
  analyzeWithBackendOrLocal,
  DEMO_MESSAGES,
  onDeviceAnalyze,
} from './src/detectorClient';
import { AnalysisResult, Channel, FeedItem } from './src/types';

type Tab = 'guard' | 'scanner' | 'history' | 'setup';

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
  const [activeTab, setActiveTab] = useState<Tab>('guard');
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

  const [activeAlert, setActiveAlert] = useState<FeedItem | null>(feed[0]);
  const [scannerText, setScannerText] = useState(DEMO_MESSAGES[0].text);
  const [scannerChannel, setScannerChannel] = useState<Channel>('sms');
  const [scannerResult, setScannerResult] = useState<AnalysisResult>(() =>
    onDeviceAnalyze(DEMO_MESSAGES[0].text)
  );
  const [historyFilter, setHistoryFilter] = useState<'all' | 'phishing' | 'suspicious' | 'safe'>('all');

  // Register PWA service worker, manifest link, and capture Android/Chrome install prompt
  useEffect(() => {
    if (typeof window === 'undefined' || typeof document === 'undefined') return;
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

  const triggerPwaInstall = async () => {
    if (!installPromptEvent) return;
    installPromptEvent.prompt();
    await installPromptEvent.userChoice;
    setInstallPromptEvent(null);
  };

  // Real-time Grammarly-style debounced scanning as the user types/pastes
  useEffect(() => {
    const timer = setTimeout(async () => {
      const res = await analyzeWithBackendOrLocal(
        scannerText,
        scannerChannel,
        backendUrl,
        geminiKey
      );
      setScannerResult(res);
    }, 280);
    return () => clearTimeout(timer);
  }, [scannerText, scannerChannel, backendUrl, geminiKey]);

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
        <View>
          <Text style={styles.brandTitle}>PhishGuard</Text>
          <Text style={styles.brandSub}>Real-Time Scam & Phishing Shield</Text>
        </View>
        <View style={styles.shieldToggle}>
          <Text style={[styles.shieldLabel, guardEnabled ? styles.onText : styles.offText]}>
            {guardEnabled ? 'GUARD ON' : 'PAUSED'}
          </Text>
          <Switch
            value={guardEnabled}
            onValueChange={setGuardEnabled}
            trackColor={{ false: '#CBD5E1', true: '#10B981' }}
          />
        </View>
      </View>

      {/* Grammarly-style Floating Heads-Up Alert */}
      {guardEnabled && (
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
      )}

      {/* Main Content */}
      <ScrollView style={styles.content} contentContainerStyle={styles.contentPad}>
        {activeTab === 'guard' && (
          <View>
            {/* Stats Strip */}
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

            {/* Simulate Incoming Notifications */}
            <View style={styles.card}>
              <Text style={styles.sectionTitle}>Simulate Incoming Notification</Text>
              <Text style={styles.helperText}>
                Tap a channel below to see PhishGuard catch a scam the instant it arrives:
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

            {/* Live Feed with Grammarly-style Inline Underlines */}
            <Text style={styles.sectionHeader}>Live Protected Messages</Text>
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
                        {badge.label} · {item.analysis.risk_score}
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

        {activeTab === 'scanner' && (
          <View>
            <View style={styles.card}>
              <Text style={styles.sectionTitle}>Grammarly-Style Instant Scanner</Text>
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

              <TextInput
                style={styles.textArea}
                multiline
                placeholder="Paste any suspicious SMS, email, WhatsApp message, or URL..."
                value={scannerText}
                onChangeText={setScannerText}
              />

              <View style={styles.scannerActions}>
                <TouchableOpacity onPress={() => setScannerText('')} style={styles.clearBtn}>
                  <Text style={styles.clearBtnText}>Clear</Text>
                </TouchableOpacity>
                <Text style={styles.latencyText}>
                  Engine: {scannerResult.engine_used} ({scannerResult.latency_ms}ms)
                </Text>
              </View>
            </View>

            {/* Live Verdict Card */}
            <View style={styles.card}>
              <View style={styles.msgHeader}>
                <Text style={styles.sectionTitle}>Live Inspection</Text>
                <View
                  style={[
                    styles.badge,
                    { backgroundColor: verdictBadgeStyle(scannerResult.verdict).bg },
                  ]}
                >
                  <Text
                    style={[
                      styles.badgeText,
                      { color: verdictBadgeStyle(scannerResult.verdict).fg },
                    ]}
                  >
                    {verdictBadgeStyle(scannerResult.verdict).label} · {scannerResult.risk_score}/100
                  </Text>
                </View>
              </View>

              <Text style={styles.attackTag}>Threat Type: {scannerResult.attack_type}</Text>
              <HighlightedText text={scannerText} highlights={scannerResult.highlights} />

              <View style={styles.actionBox}>
                <Text style={styles.actionTitle}>Recommended Action</Text>
                <Text style={styles.actionBody}>{scannerResult.recommended_action}</Text>
              </View>
            </View>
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
                        {badge.label} ({item.analysis.risk_score})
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
              <Text style={styles.sectionTitle}>Detection Backend & Gemini AI</Text>
              <Text style={styles.helperText}>
                PhishGuard runs an instant on-device analyzer offline AND connects to your FastAPI + Gemini Zero-Shot backend when available.
              </Text>
              <Text style={styles.inputLabel}>FastAPI Backend URL</Text>
              <TextInput
                style={styles.input}
                value={backendUrl}
                onChangeText={setBackendUrl}
                placeholder="http://localhost:8000"
              />
              <Text style={styles.inputLabel}>Optional Gemini API Key</Text>
              <TextInput
                style={styles.input}
                value={geminiKey}
                onChangeText={setGeminiKey}
                placeholder="AIza..."
                secureTextEntry
              />
            </View>

            <View style={styles.card}>
              <Text style={styles.sectionTitle}>Install on Mobile (PWA)</Text>
              <Text style={styles.helperText}>
                You can install PhishGuard directly on your phone from your mobile browser:{'\n'}
                • Android (Chrome): Tap the browser menu (⋮) → "Install app" or "Add to Home screen".{'\n'}
                • iPhone (Safari): Tap Share → "Add to Home Screen".
              </Text>
              {installPromptEvent && (
                <TouchableOpacity style={styles.installBtn} onPress={triggerPwaInstall}>
                  <Text style={styles.installBtnText}>Install PhishGuard App Now</Text>
                </TouchableOpacity>
              )}
            </View>

            <View style={styles.card}>
              <Text style={styles.sectionTitle}>Android System-Wide Guard Setup</Text>
              <Text style={styles.helperText}>
                1. Build with Expo Dev Client / EAS using the Kotlin services in `android-native/`.{'\n'}
                2. Enable "PhishGuard Notification Listener" in Android Settings to auto-scan incoming SMS, WhatsApp & Gmail.{'\n'}
                3. Enable "PhishGuard Accessibility Overlay" to get Grammarly-like floating alerts directly inside other apps.
              </Text>
            </View>
          </View>
        )}
      </ScrollView>

      {/* Bottom Tab Bar */}
      <View style={styles.tabBar}>
        {(
          [
            { key: 'guard', label: 'Live Guard' },
            { key: 'scanner', label: 'Scanner' },
            { key: 'history', label: 'History' },
            { key: 'setup', label: 'Setup' },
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
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: '#F1F5F9' },
  header: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    paddingHorizontal: 18,
    paddingVertical: 14,
    backgroundColor: '#FFFFFF',
    borderBottomWidth: 1,
    borderBottomColor: '#E2E8F0',
  },
  brandTitle: { fontSize: 21, fontWeight: '800', color: '#0F172A' },
  brandSub: { fontSize: 12, color: '#64748B', marginTop: 1 },
  shieldToggle: { flexDirection: 'row', alignItems: 'center', gap: 8 },
  shieldLabel: { fontSize: 11, fontWeight: '800', letterSpacing: 0.5 },
  onText: { color: '#059669' },
  offText: { color: '#64748B' },
  content: { flex: 1 },
  contentPad: { padding: 16, paddingBottom: 32 },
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
    borderRadius: 14,
    padding: 15,
    marginBottom: 12,
    borderWidth: 1,
    borderColor: '#E2E8F0',
  },
  sectionTitle: { fontSize: 16, fontWeight: '700', color: '#0F172A', marginBottom: 6 },
  sectionHeader: {
    fontSize: 14,
    fontWeight: '700',
    color: '#475569',
    marginTop: 4,
    marginBottom: 8,
    textTransform: 'uppercase',
    letterSpacing: 0.5,
  },
  helperText: { fontSize: 13, color: '#475569', lineHeight: 19, marginBottom: 10 },
  chipRow: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  simBtn: {
    backgroundColor: '#EFF6FF',
    borderColor: '#BFDBFE',
    borderWidth: 1,
    paddingHorizontal: 11,
    paddingVertical: 8,
    borderRadius: 8,
  },
  simSafe: { backgroundColor: '#F0FDF4', borderColor: '#BBF7D0' },
  simBtnText: { fontSize: 12, fontWeight: '700', color: '#1D4ED8' },
  msgHeader: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 8,
  },
  senderText: { fontSize: 13, fontWeight: '700', color: '#334155', flex: 1 },
  badge: { paddingHorizontal: 9, paddingVertical: 4, borderRadius: 999 },
  badgeText: { fontSize: 11, fontWeight: '800' },
  summaryFoot: { fontSize: 12, color: '#64748B', marginTop: 10, fontStyle: 'italic' },
  channelRow: { flexDirection: 'row', gap: 8, marginBottom: 10 },
  channelChip: {
    paddingHorizontal: 12,
    paddingVertical: 6,
    borderRadius: 999,
    backgroundColor: '#E2E8F0',
  },
  channelChipActive: { backgroundColor: '#0F172A' },
  channelChipText: { fontSize: 11, fontWeight: '700', color: '#475569' },
  channelChipTextActive: { color: '#FFFFFF' },
  textArea: {
    minHeight: 110,
    borderWidth: 1,
    borderColor: '#CBD5E1',
    borderRadius: 10,
    padding: 12,
    fontSize: 14,
    color: '#0F172A',
    backgroundColor: '#F8FAFC',
    textAlignVertical: 'top',
  },
  scannerActions: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginTop: 8,
  },
  clearBtn: { paddingVertical: 4, paddingHorizontal: 8 },
  clearBtnText: { color: '#EF4444', fontSize: 12, fontWeight: '700' },
  latencyText: { fontSize: 11, color: '#64748B' },
  attackTag: { fontSize: 13, fontWeight: '700', color: '#334155', marginBottom: 8 },
  actionBox: {
    marginTop: 12,
    padding: 10,
    borderRadius: 8,
    backgroundColor: '#F8FAFC',
    borderWidth: 1,
    borderColor: '#E2E8F0',
  },
  actionTitle: { fontSize: 11, fontWeight: '800', color: '#475569', textTransform: 'uppercase' },
  actionBody: { fontSize: 13, color: '#0F172A', marginTop: 3, lineHeight: 18 },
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
    backgroundColor: '#0F172A',
    paddingVertical: 11,
    paddingHorizontal: 16,
    borderRadius: 10,
    alignItems: 'center',
    marginTop: 4,
  },
  installBtnText: { color: '#FFFFFF', fontSize: 13, fontWeight: '800' },
  tabBar: {
    flexDirection: 'row',
    backgroundColor: '#FFFFFF',
    borderTopWidth: 1,
    borderTopColor: '#E2E8F0',
    paddingVertical: 8,
  },
  tabItem: { flex: 1, alignItems: 'center', paddingVertical: 4 },
  tabText: { fontSize: 12, fontWeight: '600', color: '#64748B' },
  tabTextActive: { color: '#0F172A', fontWeight: '800' },
  tabIndicator: {
    marginTop: 4,
    width: 22,
    height: 3,
    borderRadius: 2,
    backgroundColor: '#0F172A',
  },
});
