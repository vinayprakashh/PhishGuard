import React, { useCallback, useEffect, useRef, useState } from 'react';
import {
  ActivityIndicator,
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

type Tab = 'scan' | 'live' | 'setup';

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
  const [activeTab, setActiveTab] = useState<Tab>('scan');
  const [guardEnabled, setGuardEnabled] = useState(true);
  const [backendUrl, setBackendUrl] = useState(getDefaultBackendUrl);
  const [geminiKey, setGeminiKey] = useState('');
  const [installPromptEvent, setInstallPromptEvent] = useState<any>(null);

  const [scannerText, setScannerText] = useState('');
  const [scannerChannel, setScannerChannel] = useState<Channel>('sms');
  const [scannerResult, setScannerResult] = useState<AnalysisResult | null>(null);
  const [screenshotPreview, setScreenshotPreview] = useState<string | null>(null);
  const [scanningImage, setScanningImage] = useState(false);
  const [clipboardStatus, setClipboardStatus] = useState<string | null>(null);
  const [notifPermission, setNotifPermission] = useState<string>(() =>
    typeof Notification !== 'undefined' ? Notification.permission : 'unsupported'
  );
  const [autoClipboardGuard, setAutoClipboardGuard] = useState(false);
  const lastClipRef = useRef<string>('');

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
  const [expandedId, setExpandedId] = useState<string | null>(null);

  const fileInputRef = useRef<any>(null);

  // Web PWA setup + native-feel mobile CSS + viewport
  useEffect(() => {
    if (typeof window === 'undefined' || typeof document === 'undefined') return;
    document.title = 'VerifyPoint — Phishing Shield';

    if (!document.querySelector('link[rel="manifest"]')) {
      const link = document.createElement('link');
      link.rel = 'manifest';
      link.href = '/manifest.json';
      document.head.appendChild(link);
    }
    if (!document.querySelector('link[rel="apple-touch-icon"]')) {
      const appleIcon = document.createElement('link');
      appleIcon.rel = 'apple-touch-icon';
      appleIcon.href = '/icon-512.png';
      document.head.appendChild(appleIcon);
    }
    const existingIcon = document.querySelector('link[rel="icon"]') as HTMLLinkElement | null;
    if (existingIcon) {
      existingIcon.href = '/icon-192.png';
    }

    // Handle Android Share Target (?text=...&url=...&title=...)
    const params = new URLSearchParams(window.location.search);
    const sharedParts = [params.get('title'), params.get('text'), params.get('url')]
      .filter(Boolean)
      .join(' ')
      .trim();
    if (sharedParts) {
      setScannerText(sharedParts);
      setActiveTab('scan');
      window.history.replaceState({}, '', '/');
    }
    if (!document.getElementById('vp-mobile-css')) {
      const style = document.createElement('style');
      style.id = 'vp-mobile-css';
      style.textContent = `
        html, body { overscroll-behavior-y: contain; -webkit-tap-highlight-color: transparent; }
        textarea:focus, input:focus { outline: none; }
      `;
      document.head.appendChild(style);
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

  const handleImageFile = useCallback(
    (file: File) => {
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
    },
    [backendUrl, geminiKey, scannerChannel]
  );

  // Global Ctrl+V screenshot paste on web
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
            setActiveTab('scan');
            break;
          }
        }
      }
    };
    window.addEventListener('paste', onPaste);
    return () => window.removeEventListener('paste', onPaste);
  }, [handleImageFile]);

  // Instant 0ms on-device analysis while typing (zero choppiness), optional backend sync after 500ms
  useEffect(() => {
    if (scanningImage) return;
    const trimmed = scannerText.trim();
    if (!trimmed) {
      setScannerResult(null);
      return;
    }
    setScannerResult(onDeviceAnalyze(trimmed));

    const timer = setTimeout(async () => {
      const res = await analyzeWithBackendOrLocal(trimmed, scannerChannel, backendUrl, geminiKey);
      setScannerResult(res);
    }, 500);
    return () => clearTimeout(timer);
  }, [scannerText, scannerChannel, backendUrl, geminiKey, scanningImage]);

  const pasteFromClipboard = async () => {
    if (typeof navigator === 'undefined' || !navigator.clipboard?.readText) {
      setClipboardStatus('Tap inside the box and paste manually.');
      return;
    }
    try {
      const clip = await navigator.clipboard.readText();
      if (!clip.trim()) {
        setClipboardStatus('Clipboard is empty.');
        return;
      }
      setClipboardStatus(null);
      setScreenshotPreview(null);
      setScannerText(clip);
      setActiveTab('scan');
    } catch {
      setClipboardStatus('Allow clipboard permission or paste directly in the box.');
    }
  };

  const requestNotifPermission = async () => {
    if (typeof Notification === 'undefined') return;
    const perm = await Notification.requestPermission();
    setNotifPermission(perm);
    if (perm === 'granted') {
      new Notification('VerifyPoint Shield Active', {
        body: 'You will receive alerts when phishing or scam messages are detected.',
        icon: '/icon-192.png',
      });
    }
  };

  // Auto-check clipboard when returning to VerifyPoint if user enabled permission
  useEffect(() => {
    if (!autoClipboardGuard || typeof document === 'undefined') return;
    const checkOnFocus = async () => {
      if (document.visibilityState !== 'visible') return;
      if (!navigator.clipboard?.readText) return;
      try {
        const clip = (await navigator.clipboard.readText()).trim();
        if (clip && clip !== lastClipRef.current && clip.length >= 10) {
          lastClipRef.current = clip;
          const res = onDeviceAnalyze(clip);
          if (res.verdict !== 'safe') {
            setScannerText(clip);
            setScannerResult(res);
            setActiveTab('scan');
            if (typeof Notification !== 'undefined' && Notification.permission === 'granted') {
              new Notification(`VerifyPoint: ${res.verdict.toUpperCase()} (${res.risk_score}/100)`, {
                body: res.summary,
                icon: '/icon-192.png',
              });
            }
          }
        }
      } catch {
        // Clipboard permission denied or not focused
      }
    };
    document.addEventListener('visibilitychange', checkOnFocus);
    window.addEventListener('focus', checkOnFocus);
    return () => {
      document.removeEventListener('visibilitychange', checkOnFocus);
      window.removeEventListener('focus', checkOnFocus);
    };
  }, [autoClipboardGuard]);

  const triggerLiveAlertTest = async () => {
    const sample = DEMO_MESSAGES[Math.floor(Math.random() * 3)];
    const analysis = await analyzeWithBackendOrLocal(sample.text, sample.channel, backendUrl, geminiKey);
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
      if (typeof Notification !== 'undefined' && Notification.permission === 'granted') {
        new Notification(`VerifyPoint Alert (${analysis.risk_score}/100)`, {
          body: `${sample.sender}: ${analysis.summary}`,
          icon: '/icon-192.png',
        });
      }
    }
  };

  const triggerPwaInstall = async () => {
    if (!installPromptEvent) return;
    installPromptEvent.prompt();
    await installPromptEvent.userChoice;
    setInstallPromptEvent(null);
  };

  return (
    <SafeAreaView style={styles.root}>
      <StatusBar barStyle="dark-content" />

      {/* Minimal Header */}
      <View style={styles.header}>
        <View style={styles.headerInner}>
          <View style={styles.brandRow}>
            <View style={styles.logoBadge}>
              <Text style={styles.logoText}>VP</Text>
            </View>
            <Text style={styles.brandTitle}>VerifyPoint</Text>
          </View>
          <View style={styles.shieldToggle}>
            <Text style={[styles.shieldLabel, guardEnabled ? styles.onText : styles.offText]}>
              {guardEnabled ? 'LIVE' : 'OFF'}
            </Text>
            <Switch
              value={guardEnabled}
              onValueChange={setGuardEnabled}
              trackColor={{ false: '#CBD5E1', true: '#4F46E5' }}
            />
          </View>
        </View>
      </View>

      {/* Smooth Animated Heads-Up Alert */}
      {guardEnabled && (
        <View style={styles.centeredWrap}>
          <FloatingAlertBanner
            item={activeAlert}
            onInspect={(item) => {
              setScannerText(item.text);
              setScannerChannel(item.channel);
              setActiveTab('scan');
              setActiveAlert(null);
            }}
            onDismiss={() => setActiveAlert(null)}
          />
        </View>
      )}

      <ScrollView
        style={styles.content}
        contentContainerStyle={styles.contentPad}
        keyboardShouldPersistTaps="handled"
      >
        <View style={styles.centeredWrap}>
          {activeTab === 'scan' && (
            <View>
              {/* Input Card */}
              <View style={styles.card}>
                <View style={styles.channelRow}>
                  {(['sms', 'email', 'whatsapp', 'url'] as Channel[]).map((ch) => (
                    <TouchableOpacity
                      key={ch}
                      onPress={() => setScannerChannel(ch)}
                      style={[styles.chip, scannerChannel === ch && styles.chipActive]}
                    >
                      <Text style={[styles.chipText, scannerChannel === ch && styles.chipTextActive]}>
                        {ch.toUpperCase()}
                      </Text>
                    </TouchableOpacity>
                  ))}
                </View>

                <TextInput
                  style={styles.textArea}
                  multiline
                  placeholder="Paste suspicious text, link, or Ctrl+V a screenshot..."
                  placeholderTextColor="#94A3B8"
                  value={scannerText}
                  onChangeText={setScannerText}
                />

                {Platform.OS === 'web' && (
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
                )}

                {/* Compact 1-Row Action Bar */}
                <View style={styles.actionBar}>
                  {Platform.OS === 'web' && (
                    <TouchableOpacity
                      style={styles.primaryBtn}
                      onPress={() => fileInputRef.current?.click()}
                    >
                      <Text style={styles.primaryBtnText}>
                        {scanningImage ? 'Reading...' : 'Upload Screenshot'}
                      </Text>
                    </TouchableOpacity>
                  )}
                  <TouchableOpacity style={styles.secondaryBtn} onPress={pasteFromClipboard}>
                    <Text style={styles.secondaryBtnText}>Paste Clipboard</Text>
                  </TouchableOpacity>
                  {(scannerText || screenshotPreview) && (
                    <TouchableOpacity
                      style={styles.clearBtn}
                      onPress={() => {
                        setScannerText('');
                        setScreenshotPreview(null);
                        setScannerResult(null);
                        setClipboardStatus(null);
                      }}
                    >
                      <Text style={styles.clearBtnText}>Clear</Text>
                    </TouchableOpacity>
                  )}
                </View>

                {clipboardStatus && <Text style={styles.hintText}>{clipboardStatus}</Text>}

                {scanningImage && (
                  <View style={styles.loadingRow}>
                    <ActivityIndicator size="small" color="#4F46E5" />
                    <Text style={styles.loadingText}>Extracting text from screenshot...</Text>
                  </View>
                )}

                {screenshotPreview && !scanningImage && (
                  <Image
                    source={{ uri: screenshotPreview }}
                    style={styles.previewImg}
                    resizeMode="contain"
                  />
                )}

                {/* Subtle Sample Pills when empty */}
                {!scannerText && !screenshotPreview && (
                  <View style={styles.sampleRow}>
                    <Text style={styles.sampleLabel}>Try:</Text>
                    <TouchableOpacity
                      style={styles.samplePill}
                      onPress={() => {
                        setScannerChannel('sms');
                        setScannerText(DEMO_MESSAGES[0].text);
                      }}
                    >
                      <Text style={styles.samplePillText}>Bank Scam</Text>
                    </TouchableOpacity>
                    <TouchableOpacity
                      style={styles.samplePill}
                      onPress={() => {
                        setScannerChannel('email');
                        setScannerText(DEMO_MESSAGES[1].text);
                      }}
                    >
                      <Text style={styles.samplePillText}>Fake Email</Text>
                    </TouchableOpacity>
                    <TouchableOpacity
                      style={styles.samplePill}
                      onPress={() => {
                        setScannerChannel('sms');
                        setScannerText(DEMO_MESSAGES[3].text);
                      }}
                    >
                      <Text style={styles.samplePillText}>Safe SMS</Text>
                    </TouchableOpacity>
                  </View>
                )}
              </View>

              {/* Result Card (only shown when there is a result) */}
              {scannerResult && (
                <View style={styles.card}>
                  <RiskGauge
                    score={scannerResult.risk_score}
                    verdict={scannerResult.verdict}
                    attackType={scannerResult.attack_type}
                  />
                  <Text style={styles.verdictSummary}>{scannerResult.summary}</Text>

                  {scannerResult.highlights.length > 0 && (
                    <View style={styles.highlightsBox}>
                      <HighlightedText text={scannerText} highlights={scannerResult.highlights} />
                    </View>
                  )}

                  <Text style={styles.adviceText}>{scannerResult.recommended_action}</Text>
                </View>
              )}
            </View>
          )}

          {activeTab === 'live' && (
            <View>
              <View style={styles.liveTopRow}>
                <TouchableOpacity style={styles.primaryBtn} onPress={pasteFromClipboard}>
                  <Text style={styles.primaryBtnText}>Check Copied Text</Text>
                </TouchableOpacity>
                <TouchableOpacity style={styles.secondaryBtn} onPress={triggerLiveAlertTest}>
                  <Text style={styles.secondaryBtnText}>Test Live Alert</Text>
                </TouchableOpacity>
              </View>

              {feed.map((item) => {
                const isPhish = item.analysis.verdict === 'phishing';
                const isSusp = item.analysis.verdict === 'suspicious';
                const badgeBg = isPhish ? '#FEE2E2' : isSusp ? '#FEF3C7' : '#DCFCE7';
                const badgeFg = isPhish ? '#B91C1C' : isSusp ? '#B45309' : '#15803D';
                const isOpen = expandedId === item.id;

                return (
                  <TouchableOpacity
                    key={item.id}
                    activeOpacity={0.8}
                    style={styles.feedCard}
                    onPress={() => setExpandedId(isOpen ? null : item.id)}
                  >
                    <View style={styles.feedTop}>
                      <Text style={styles.feedSender} numberOfLines={1}>
                        {item.channel.toUpperCase()} · {item.sender}
                      </Text>
                      <View style={[styles.badge, { backgroundColor: badgeBg }]}>
                        <Text style={[styles.badgeText, { color: badgeFg }]}>
                          {item.analysis.risk_score}/100
                        </Text>
                      </View>
                    </View>

                    {isOpen ? (
                      <View style={styles.feedExpanded}>
                        <HighlightedText text={item.text} highlights={item.analysis.highlights} />
                      </View>
                    ) : (
                      <Text style={styles.feedSnippet} numberOfLines={2}>
                        {item.text}
                      </Text>
                    )}
                  </TouchableOpacity>
                );
              })}
            </View>
          )}

          {activeTab === 'setup' && (
            <View>
              <View style={styles.card}>
                <Text style={styles.cardTitle}>Message &amp; Alert Permissions</Text>
                <Text style={styles.helperText}>
                  Allow alerts &amp; clipboard access so VerifyPoint can warn you right away when you copy a suspicious message, or use Android Share → VerifyPoint from SMS/WhatsApp.
                </Text>
                <View style={styles.actionBar}>
                  <TouchableOpacity style={styles.primaryBtn} onPress={requestNotifPermission}>
                    <Text style={styles.primaryBtnText}>
                      {notifPermission === 'granted' ? 'Alerts Allowed ✓' : 'Allow Alert Notifications'}
                    </Text>
                  </TouchableOpacity>
                  <TouchableOpacity
                    style={autoClipboardGuard ? styles.primaryBtn : styles.secondaryBtn}
                    onPress={async () => {
                      const next = !autoClipboardGuard;
                      setAutoClipboardGuard(next);
                      if (next) await pasteFromClipboard();
                    }}
                  >
                    <Text style={autoClipboardGuard ? styles.primaryBtnText : styles.secondaryBtnText}>
                      {autoClipboardGuard ? 'Auto-Clipboard ON ✓' : 'Enable Auto-Clipboard'}
                    </Text>
                  </TouchableOpacity>
                </View>
              </View>

              <View style={styles.card}>
                <Text style={styles.cardTitle}>Install on Phone</Text>
                <Text style={styles.helperText}>
                  Android Chrome: ⋮ → Install app{'\n'}
                  iPhone Safari: Share → Add to Home Screen
                </Text>
                {installPromptEvent && (
                  <TouchableOpacity style={styles.primaryBtn} onPress={triggerPwaInstall}>
                    <Text style={styles.primaryBtnText}>Install VerifyPoint</Text>
                  </TouchableOpacity>
                )}
              </View>

              <View style={styles.card}>
                <Text style={styles.cardTitle}>AI Vision &amp; Backend (Optional)</Text>
                <Text style={styles.inputLabel}>Gemini API Key (optional)</Text>
                <TextInput
                  style={styles.input}
                  value={geminiKey}
                  onChangeText={setGeminiKey}
                  placeholder="AIza..."
                  placeholderTextColor="#94A3B8"
                  secureTextEntry
                />
                <Text style={styles.inputLabel}>Backend URL</Text>
                <TextInput
                  style={styles.input}
                  value={backendUrl}
                  onChangeText={setBackendUrl}
                  placeholder="https://verifypointtwo.vercel.app"
                  placeholderTextColor="#94A3B8"
                />
              </View>
            </View>
          )}
        </View>
      </ScrollView>

      {/* Clean 3-Tab Bottom Bar */}
      <View style={styles.tabBar}>
        <View style={styles.tabBarInner}>
          {(
            [
              { key: 'scan', label: 'Scan' },
              { key: 'live', label: 'Live Feed' },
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
      </View>
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: '#F8FAFC' },
  centeredWrap: { width: '100%', maxWidth: 680, alignSelf: 'center' },
  header: {
    backgroundColor: '#FFFFFF',
    borderBottomWidth: 1,
    borderBottomColor: '#E2E8F0',
    paddingVertical: 10,
    paddingHorizontal: 16,
  },
  headerInner: {
    width: '100%',
    maxWidth: 680,
    alignSelf: 'center',
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  brandRow: { flexDirection: 'row', alignItems: 'center', gap: 10 },
  logoBadge: {
    width: 32,
    height: 32,
    borderRadius: 9,
    backgroundColor: '#4F46E5',
    alignItems: 'center',
    justifyContent: 'center',
  },
  logoText: { color: '#FFFFFF', fontWeight: '900', fontSize: 13 },
  brandTitle: { fontSize: 18, fontWeight: '800', color: '#0F172A' },
  shieldToggle: { flexDirection: 'row', alignItems: 'center', gap: 6 },
  shieldLabel: { fontSize: 11, fontWeight: '800', letterSpacing: 0.5 },
  onText: { color: '#4F46E5' },
  offText: { color: '#94A3B8' },
  content: { flex: 1 },
  contentPad: { padding: 14, paddingBottom: 28 },
  card: {
    backgroundColor: '#FFFFFF',
    borderRadius: 16,
    padding: 14,
    marginBottom: 12,
    borderWidth: 1,
    borderColor: '#E2E8F0',
  },
  channelRow: { flexDirection: 'row', gap: 6, marginBottom: 10 },
  chip: {
    paddingHorizontal: 10,
    paddingVertical: 5,
    borderRadius: 999,
    backgroundColor: '#F1F5F9',
  },
  chipActive: { backgroundColor: '#4F46E5' },
  chipText: { fontSize: 11, fontWeight: '700', color: '#64748B' },
  chipTextActive: { color: '#FFFFFF' },
  textArea: {
    minHeight: 96,
    borderWidth: 1,
    borderColor: '#E2E8F0',
    borderRadius: 12,
    padding: 12,
    fontSize: 14.5,
    lineHeight: 21,
    color: '#0F172A',
    backgroundColor: '#F8FAFC',
    textAlignVertical: 'top',
  },
  actionBar: {
    flexDirection: 'row',
    flexWrap: 'wrap',
    alignItems: 'center',
    gap: 8,
    marginTop: 10,
  },
  primaryBtn: {
    backgroundColor: '#4F46E5',
    paddingHorizontal: 14,
    paddingVertical: 9,
    borderRadius: 10,
  },
  primaryBtnText: { color: '#FFFFFF', fontSize: 12.5, fontWeight: '700' },
  secondaryBtn: {
    backgroundColor: '#EEF2FF',
    paddingHorizontal: 14,
    paddingVertical: 9,
    borderRadius: 10,
  },
  secondaryBtnText: { color: '#4338CA', fontSize: 12.5, fontWeight: '700' },
  clearBtn: { marginLeft: 'auto', paddingHorizontal: 8, paddingVertical: 6 },
  clearBtnText: { color: '#EF4444', fontSize: 12.5, fontWeight: '700' },
  hintText: { fontSize: 12, color: '#64748B', marginTop: 8 },
  loadingRow: { flexDirection: 'row', alignItems: 'center', gap: 8, marginTop: 10 },
  loadingText: { fontSize: 12.5, color: '#4F46E5', fontWeight: '600' },
  previewImg: {
    width: '100%',
    height: 140,
    borderRadius: 10,
    marginTop: 10,
    backgroundColor: '#F1F5F9',
  },
  sampleRow: {
    flexDirection: 'row',
    alignItems: 'center',
    flexWrap: 'wrap',
    gap: 6,
    marginTop: 12,
  },
  sampleLabel: { fontSize: 12, color: '#94A3B8', fontWeight: '600' },
  samplePill: {
    backgroundColor: '#F1F5F9',
    paddingHorizontal: 10,
    paddingVertical: 5,
    borderRadius: 999,
  },
  samplePillText: { fontSize: 11.5, color: '#334155', fontWeight: '700' },
  verdictSummary: { fontSize: 13.5, fontWeight: '600', color: '#0F172A', lineHeight: 19 },
  highlightsBox: {
    marginTop: 10,
    padding: 10,
    borderRadius: 10,
    backgroundColor: '#F8FAFC',
    borderWidth: 1,
    borderColor: '#E2E8F0',
  },
  adviceText: { fontSize: 12.5, color: '#475569', marginTop: 8, lineHeight: 18 },
  liveTopRow: { flexDirection: 'row', gap: 8, marginBottom: 12 },
  feedCard: {
    backgroundColor: '#FFFFFF',
    borderRadius: 14,
    padding: 12,
    marginBottom: 8,
    borderWidth: 1,
    borderColor: '#E2E8F0',
  },
  feedTop: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginBottom: 4,
  },
  feedSender: { fontSize: 12.5, fontWeight: '700', color: '#0F172A', flex: 1, marginRight: 8 },
  badge: { paddingHorizontal: 8, paddingVertical: 3, borderRadius: 999 },
  badgeText: { fontSize: 11, fontWeight: '800' },
  feedSnippet: { fontSize: 13, color: '#64748B', lineHeight: 18 },
  feedExpanded: { marginTop: 6 },
  cardTitle: { fontSize: 15, fontWeight: '800', color: '#0F172A', marginBottom: 6 },
  helperText: { fontSize: 13, color: '#475569', lineHeight: 20, marginBottom: 10 },
  inputLabel: { fontSize: 12, fontWeight: '700', color: '#334155', marginTop: 8, marginBottom: 4 },
  input: {
    borderWidth: 1,
    borderColor: '#E2E8F0',
    borderRadius: 10,
    paddingHorizontal: 12,
    paddingVertical: 9,
    fontSize: 14,
    backgroundColor: '#F8FAFC',
    color: '#0F172A',
  },
  tabBar: {
    backgroundColor: '#FFFFFF',
    borderTopWidth: 1,
    borderTopColor: '#E2E8F0',
    paddingVertical: 8,
  },
  tabBarInner: {
    width: '100%',
    maxWidth: 680,
    alignSelf: 'center',
    flexDirection: 'row',
  },
  tabItem: { flex: 1, alignItems: 'center', paddingVertical: 4 },
  tabText: { fontSize: 12.5, fontWeight: '600', color: '#64748B' },
  tabTextActive: { color: '#4F46E5', fontWeight: '800' },
  tabIndicator: {
    marginTop: 4,
    width: 22,
    height: 3,
    borderRadius: 2,
    backgroundColor: '#4F46E5',
  },
});
