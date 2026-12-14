#include "PingActivity.h"

#include <EpdFontFamily.h>
#include <GfxRenderer.h>
#include <I18n.h>
#include <WiFi.h>
#include <WiFiClient.h>

#include <memory>
#include <string>

#include "MappedInputManager.h"
#include "activities/RenderLock.h"
#include "activities/network/WifiSelectionActivity.h"
#include "activities/util/KeyboardEntryActivity.h"
#include "components/UITheme.h"
#include "fontIds.h"

void PingActivity::onEnter() {
  Activity::onEnter();
  results.clear();
  totalSent = 0;
  totalSuccess = 0;
  minRtt = 0;
  maxRtt = 0;
  totalRtt = 0;
  notConnected = false;
  state = PINGING;
  promptHost();
}

void PingActivity::onExit() {
  if (WiFi.getMode() != WIFI_MODE_NULL) WiFi.disconnect(false);  // tile owns the link it raised
  Activity::onExit();
}

void PingActivity::promptHost() {
  startActivityForResult(std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, "Ping host/IP", "1.1.1.1", 253),
                         [this](const ActivityResult& result) {
                           if (result.isCancelled) {
                             finish();
                             return;
                           }
                           targetHost = std::get<KeyboardResult>(result.data).text;
                           if (targetHost.empty()) {
                             finish();
                             return;
                           }
                           ensureWifiThenPing();
                         });
}

void PingActivity::ensureWifiThenPing() {
  if (WiFi.status() == WL_CONNECTED) {
    state = PINGING;
    lastPingTime = 0;
    requestUpdate();
    return;
  }
  startActivityForResult(std::make_unique<WifiSelectionActivity>(renderer, mappedInput),
                         [this](const ActivityResult& result) {
                           if (!result.isCancelled && WiFi.status() == WL_CONNECTED) {
                             state = PINGING;
                             lastPingTime = 0;
                           } else {
                             notConnected = true;
                             state = SUMMARY;
                           }
                           requestUpdate();
                         });
}

void PingActivity::doPing() {
  PingResult pr;
  if (WiFi.status() != WL_CONNECTED) {
    pr.success = false;
  } else {
    WiFiClient client;
    const unsigned long start = millis();
    const bool ok = client.connect(targetHost.c_str(), PING_PORT, CONNECT_TIMEOUT_MS);
    const unsigned long rtt = millis() - start;
    client.stop();
    pr.success = ok;
    pr.rttMs = ok ? rtt : 0;
    if (ok) {
      totalSuccess++;
      totalRtt += rtt;
      if (totalSuccess == 1) {
        minRtt = rtt;
        maxRtt = rtt;
      } else {
        if (rtt < minRtt) minRtt = rtt;
        if (rtt > maxRtt) maxRtt = rtt;
      }
    }
  }

  results.push_back(pr);
  if (static_cast<int>(results.size()) > MAX_DISPLAY_RESULTS) results.erase(results.begin());
  totalSent++;
}

void PingActivity::loop() {
  using B = MappedInputManager::Button;

  if (state == PINGING) {
    if (mappedInput.wasReleased(B::Back)) {
      state = SUMMARY;
      requestUpdate();
      return;
    }
    const unsigned long now = millis();
    if (now - lastPingTime >= PING_INTERVAL_MS) {
      lastPingTime = now;
      doPing();
      requestUpdate();
    }
    return;
  }

  // SUMMARY
  if (mappedInput.wasReleased(B::Back) || mappedInput.wasReleased(B::Confirm)) {
    finish();
  }
}

void PingActivity::render(RenderLock&&) {
  renderer.clearScreen();
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_PING));

  if (state == PINGING) {
    renderPinging();
  } else {
    renderSummary();
  }
  renderer.displayBuffer();
}

void PingActivity::renderPinging() const {
  const auto& metrics = UITheme::getInstance().getMetrics();
  int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing * 2;
  const int lineH = renderer.getLineHeight(UI_10_FONT_ID);
  const int leftPad = metrics.contentSidePadding;

  const std::string hostLine = "TCP :" + std::to_string(PING_PORT) + " -> " + targetHost;
  renderer.drawText(UI_10_FONT_ID, leftPad, y, hostLine.c_str());
  y += lineH + 5;

  for (const auto& r : results) {
    char buf[64];
    if (r.success)
      snprintf(buf, sizeof(buf), "Reply: %lu ms", r.rttMs);
    else
      snprintf(buf, sizeof(buf), "Timeout");
    renderer.drawText(UI_10_FONT_ID, leftPad, y, buf);
    y += lineH;
  }

  y += 10;
  if (totalSent > 0) {
    const int lossPercent = ((totalSent - totalSuccess) * 100) / totalSent;
    char statsBuf[128];
    snprintf(statsBuf, sizeof(statsBuf), "Sent:%d OK:%d Loss:%d%%", totalSent, totalSuccess, lossPercent);
    renderer.drawText(UI_10_FONT_ID, leftPad, y, statsBuf);
    y += lineH;
    if (totalSuccess > 0) {
      const unsigned long avgRtt = totalRtt / totalSuccess;
      char rttBuf[80];
      snprintf(rttBuf, sizeof(rttBuf), "Min:%lu Avg:%lu Max:%lu ms", minRtt, avgRtt, maxRtt);
      renderer.drawText(UI_10_FONT_ID, leftPad, y, rttBuf);
    }
  }

  const auto labels = mappedInput.mapLabels("Summary", "", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}

void PingActivity::renderSummary() const {
  const int pageHeight = renderer.getScreenHeight();
  const int lineH = renderer.getLineHeight(UI_10_FONT_ID);
  int y = pageHeight / 2 - lineH * 3;

  renderer.drawCenteredText(UI_12_FONT_ID, y, "Ping Summary", true, EpdFontFamily::BOLD);
  y += 40;

  if (notConnected) {
    renderer.drawCenteredText(UI_10_FONT_ID, y, "WiFi not connected");
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    return;
  }

  const std::string hostLine = "Host: " + targetHost;
  renderer.drawCenteredText(UI_10_FONT_ID, y, hostLine.c_str());
  y += lineH + 5;

  char buf[80];
  snprintf(buf, sizeof(buf), "Sent: %d  Received: %d", totalSent, totalSuccess);
  renderer.drawCenteredText(UI_10_FONT_ID, y, buf);
  y += lineH + 5;

  if (totalSent > 0) {
    const int loss = ((totalSent - totalSuccess) * 100) / totalSent;
    snprintf(buf, sizeof(buf), "Packet Loss: %d%%", loss);
    renderer.drawCenteredText(UI_10_FONT_ID, y, buf);
    y += lineH + 5;
  }
  if (totalSuccess > 0) {
    const unsigned long avg = totalRtt / totalSuccess;
    snprintf(buf, sizeof(buf), "RTT min/avg/max: %lu/%lu/%lu ms", minRtt, avg, maxRtt);
    renderer.drawCenteredText(UI_10_FONT_ID, y, buf);
  }

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}
