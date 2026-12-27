package com.phishguard.mobile

import android.app.Notification
import android.content.Intent
import android.os.Build
import android.service.notification.NotificationListenerService
import android.service.notification.StatusBarNotification
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

/**
 * Real-time NotificationListenerService (Grammarly-like background guard).
 * Intercepts incoming SMS, Email, and Chat notifications the moment they arrive
 * and flags phishing/scam attempts with an immediate heads-up alert.
 */
class PhishGuardNotificationService : NotificationListenerService() {

    private val scope = CoroutineScope(Dispatchers.IO)

    private val watchedPackages = setOf(
        "com.google.android.apps.messaging", // Google Messages (SMS)
        "com.android.mms",                   // Stock SMS
        "com.whatsapp",                      // WhatsApp
        "com.google.android.gm",             // Gmail
        "com.microsoft.office.outlook",      // Outlook
        "org.telegram.messenger"             // Telegram
    )

    override fun onNotificationPosted(sbn: StatusBarNotification?) {
        sbn ?: return
        if (sbn.packageName !in watchedPackages) return

        val extras = sbn.notification.extras ?: return
        val title = extras.getString(Notification.EXTRA_TITLE) ?: "Unknown Sender"
        val body = extras.getCharSequence(Notification.EXTRA_TEXT)?.toString()
            ?: extras.getCharSequence(Notification.EXTRA_BIG_TEXT)?.toString()
            ?: return

        val channel = when (sbn.packageName) {
            "com.google.android.gm", "com.microsoft.office.outlook" -> "email"
            "com.whatsapp", "org.telegram.messenger" -> "whatsapp"
            else -> "sms"
        }

        scope.launch {
            analyzeAndAlert(title, body, channel)
        }
    }

    private fun analyzeAndAlert(sender: String, text: String, channel: String) {
        try {
            val endpoint = URL("http://10.0.2.2:8000/api/analyze")
            val conn = (endpoint.openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                setRequestProperty("Content-Type", "application/json")
                doOutput = true
                connectTimeout = 4000
                readTimeout = 6000
            }

            val payload = JSONObject().apply {
                put("text", text)
                put("channel", channel)
                put("sender", sender)
                put("use_llm", true)
            }

            conn.outputStream.use { it.write(payload.toString().toByteArray()) }

            if (conn.responseCode == 200) {
                val resp = conn.inputStream.bufferedReader().readText()
                val json = JSONObject(resp)
                val verdict = json.optString("verdict", "safe")
                val riskScore = json.optInt("risk_score", 0)
                val summary = json.optString("summary", "")

                if (verdict == "phishing" || verdict == "suspicious") {
                    val alertIntent = Intent("com.phishguard.PHISHING_DETECTED").apply {
                        putExtra("sender", sender)
                        putExtra("channel", channel)
                        putExtra("verdict", verdict)
                        putExtra("risk_score", riskScore)
                        putExtra("summary", summary)
                        putExtra("text", text)
                    }
                    sendBroadcast(alertIntent)
                    Log.w("PhishGuard", "ALERT [$verdict $riskScore/100] from $sender: $summary")
                }
            }
        } catch (e: Exception) {
            Log.e("PhishGuard", "Background scan error: ${e.message}")
        }
    }
}
