#include "DnsLookupActivity.h"

#include <EpdFontFamily.h>
#include <GfxRenderer.h>
#include <I18n.h>
#include <WiFi.h>

#include <memory>
#include <string>

#include "MappedInputManager.h"
#include "activities/RenderLock.h"
#include "activities/network/WifiSelectionActivity.h"
#include "activities/util/KeyboardEntryActivity.h"
#include "components/UITheme.h"
#include "fontIds.h"

void DnsLookupActivity::onEnter() {
  Activity::onEnter();
  state = RESOLVING;
  resolvedIP.clear();
  resolutionFailed = false;
  notConnected = false;
  promptHostname();
}

void DnsLookupActivity::onExit() {
  // This tile owns the connection it brought up, so drop it on exit (matches
  // CrossPoint's other on-demand network activities). onExit runs under the
  // framework render lock.
  if (WiFi.getMode() != WIFI_MODE_NULL) WiFi.disconnect(false);
  Activity::onExit();
}

void DnsLookupActivity::promptHostname() {
  startActivityForResult(
      std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, tr(STR_DNS_LOOKUP), hostname, 253, InputType::Url),
      [this](const ActivityResult& result) {
        if (result.isCancelled) {
          finish();
          return;
        }
        hostname = std::get<KeyboardResult>(result.data).text;
        if (hostname.empty()) {
          finish();
          return;
        }
        ensureWifiThenResolve();
      });
}

void DnsLookupActivity::ensureWifiThenResolve() {
  state = RESOLVING;
  notConnected = false;
  requestUpdate();

  if (WiFi.status() == WL_CONNECTED) {
    doResolve();
    return;
  }
  startActivityForResult(std::make_unique<WifiSelectionActivity>(renderer, mappedInput),
                         [this](const ActivityResult& result) {
                           if (!result.isCancelled && WiFi.status() == WL_CONNECTED) {
                             doResolve();
                           } else {
                             notConnected = true;
                             state = RESULTS;
                             requestUpdate();
                           }
                         });
}

void DnsLookupActivity::doResolve() {
  state = RESOLVING;
  requestUpdate();

  IPAddress ip;
  const unsigned long start = millis();
  const int ret = WiFi.hostByName(hostname.c_str(), ip);
  resolutionTimeMs = millis() - start;

  if (ret == 1) {
    char buf[16];
    snprintf(buf, sizeof(buf), "%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]);
    resolvedIP = buf;
    resolutionFailed = false;
  } else {
    resolvedIP.clear();
    resolutionFailed = true;
  }
  state = RESULTS;
  requestUpdate();
}

void DnsLookupActivity::loop() {
  using B = MappedInputManager::Button;
  if (state != RESULTS) return;

  if (mappedInput.wasReleased(B::Back)) {
    finish();
    return;
  }
  if (mappedInput.wasReleased(B::Confirm)) {
    promptHostname();  // look up another host
  }
}

void DnsLookupActivity::render(RenderLock&&) {
  renderer.clearScreen();
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_DNS_LOOKUP));

  if (state == RESOLVING) {
    renderer.drawCenteredText(UI_10_FONT_ID, renderer.getScreenHeight() / 2, "Resolving...");
  } else {
    renderResults();
  }
  renderer.displayBuffer();
}

void DnsLookupActivity::renderResults() const {
  const int pageHeight = renderer.getScreenHeight();
  const int lineH = renderer.getLineHeight(UI_10_FONT_ID);
  int y = pageHeight / 2 - lineH * 2;

  const std::string hostLine = "Host: " + hostname;
  renderer.drawCenteredText(UI_10_FONT_ID, y, hostLine.c_str());
  y += lineH + 10;

  if (notConnected) {
    renderer.drawCenteredText(UI_12_FONT_ID, y, "WiFi not connected", true, EpdFontFamily::BOLD);
  } else if (resolutionFailed) {
    renderer.drawCenteredText(UI_12_FONT_ID, y, "Resolution failed", true, EpdFontFamily::BOLD);
  } else {
    const std::string ipLine = "IP: " + resolvedIP;
    renderer.drawCenteredText(UI_12_FONT_ID, y, ipLine.c_str(), true, EpdFontFamily::BOLD);
    y += lineH + 10;
    char timeBuf[48];
    snprintf(timeBuf, sizeof(timeBuf), "Resolved in %lu ms", resolutionTimeMs);
    renderer.drawCenteredText(UI_10_FONT_ID, y, timeBuf);
  }

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Again", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}
