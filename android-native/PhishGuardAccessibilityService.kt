package com.phishguard.mobile

import android.accessibilityservice.AccessibilityService
import android.graphics.PixelFormat
import android.view.Gravity
import android.view.LayoutInflater
import android.view.View
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo
import android.widget.TextView
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Grammarly-style AccessibilityService.
 * Inspects visible text on screen in messaging/email apps and shows a floating
 * warning pill whenever a phishing link or social engineering trick is spotted.
 */
class PhishGuardAccessibilityService : AccessibilityService() {

    private var windowManager: WindowManager? = null
    private var floatingBanner: View? = null
    private val scope = CoroutineScope(Dispatchers.Main)
    private var debounceJob: Job? = null
    private var lastScannedText = ""

    override fun onServiceConnected() {
        super.onServiceConnected()
        windowManager = getSystemService(WINDOW_SERVICE) as WindowManager
    }

    override fun onAccessibilityEvent(event: AccessibilityEvent?) {
        val root = rootInActiveWindow ?: return
        val visibleText = extractVisibleText(root).trim()
        if (visibleText.length < 15 || visibleText == lastScannedText) return

        debounceJob?.cancel()
        debounceJob = scope.launch {
            delay(450) // Debounce like Grammarly
            lastScannedText = visibleText
            if (quickOnDeviceCheck(visibleText)) {
                showFloatingAlert(
                    "⚠️ Phishing Trick Detected",
                    "Suspicious link or urgency/OTP request found on screen."
                )
            } else {
                dismissFloatingAlert()
            }
        }
    }

    private fun extractVisibleText(node: AccessibilityNodeInfo?): String {
        if (node == null) return ""
        val sb = StringBuilder()
        node.text?.let { sb.append(it).append(" ") }
        for (i in 0 until node.childCount) {
            sb.append(extractVisibleText(node.getChild(i)))
        }
        return sb.toString()
    }

    private fun quickOnDeviceCheck(text: String): Boolean {
        val lower = text.lowercase()
        val hasUrgency = listOf("account suspended", "update kyc", "share otp", "within 24 hours", "you have won")
            .any { lower.contains(it) }
        val hasSuspiciousLink = listOf("bit.ly/", ".xyz/", ".tk/", "docs.google.com/forms")
            .any { lower.contains(it) }
        return hasUrgency || hasSuspiciousLink
    }

    private fun showFloatingAlert(title: String, message: String) {
        if (floatingBanner != null) return
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE,
            PixelFormat.TRANSLUCENT
        ).apply {
            gravity = Gravity.TOP or Gravity.CENTER_HORIZONTAL
            y = 120
        }

        val banner = TextView(this).apply {
            text = "$title\n$message"
            setBackgroundColor(0xFFD32F2F.toInt())
            setTextColor(0xFFFFFFFF.toInt())
            setPadding(36, 28, 36, 28)
            setOnClickListener { dismissFloatingAlert() }
        }
        floatingBanner = banner
        windowManager?.addView(banner, params)
    }

    private fun dismissFloatingAlert() {
        floatingBanner?.let {
            windowManager?.removeView(it)
            floatingBanner = null
        }
    }

    override fun onInterrupt() {
        dismissFloatingAlert()
    }
}
