# PhishGuard — Grammarly-Like Real-Time Phishing & Scam Shield

PhishGuard is a **Grammarly-like mobile security assistant** built on top of the [Zero-Shot Phishing Detection](https://github.com/vkvarun719/Zero-shot-phishing) research repository. Just as Grammarly underlines grammar mistakes and pops up instant suggestions while you read or type, PhishGuard inspects incoming **SMS, Emails, WhatsApp/Telegram messages, and URLs** in real time, highlights the exact deceptive phrases or malicious links, and immediately alerts the user with a risk score and 1-sentence explanation.

---

## Architecture

```text
Incoming SMS / Email / Chat Notification
   │
   ├──► [Android Native Bridge] NotificationListenerService & AccessibilityService
   │         └─► Instant Floating Grammarly-Style Heads-Up Alert
   │
   ├──► [Expo Mobile App (Android / iOS / Web)]
   │         ├─► Live Guard Feed (auto-scans incoming messages + floating alert banner)
   │         ├─► Grammarly-Style Inline Highlighter (red/amber underlines + tap-to-inspect cards)
   │         ├─► Real-Time Quick Scanner (paste/type SMS, Email, URL)
   │         └─► Threat History & Protection Settings
   │
   └──► [FastAPI Zero-Shot Detection Engine]
             ├─► Layer 1: <5ms Lexical & Social Engineering Span Analyzer (works offline)
             │      • Fixes Trusted Infrastructure Blind Spot (docs.google.com, forms.gle, etc.)
             │      • Extracts exact character spans for Grammarly-style inline highlights
             └─► Layer 2: Google Gemini Zero-Shot Classifier (when GEMINI_API_KEY is set)
```

---

## Project Structure

- `backend/` — FastAPI server + Hybrid Zero-Shot Phishing & Scam Detector (`detector.py`, `main.py`, `test_detector.py`)
- `mobile/` — Expo (React Native + TypeScript) mobile app for Android, iOS, and Web
- `android-native/` — Native Kotlin `NotificationListenerService` & `AccessibilityService` for system-wide Grammarly-like alerts on Android
- `research/` — Reference dataset (`phishing_dataset.csv`) and evaluation script (`auto_eval.py`) from the original `Zero-shot-phishing` repository

---

## Quick Start

### 1. Start the Detection Backend
```powershell
cd D:\pbl\PhishGuard\backend
.\venv\Scripts\activate
# Optional: set GEMINI_API_KEY in .env for Gemini Zero-Shot LLM mode (works offline too!)
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

### 2. Run the Mobile App (Web / Android / iOS)
```powershell
cd D:\pbl\PhishGuard\mobile
npm run web      # Instant browser preview
# or
npx expo start   # Scan QR code with Expo Go on Android/iOS
```
