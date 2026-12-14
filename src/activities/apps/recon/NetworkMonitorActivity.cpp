#include "NetworkMonitorActivity.h"

#include <I18n.h>
#include <WiFi.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "MappedInputManager.h"
#include "ReconHelpers.h"
#include "ReconListView.h"
#include "activities/RenderLock.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "util/ButtonNavigator.h"

// ---- lifecycle ----

void NetworkMonitorActivity::onEnter() {
  Activity::onEnter();
  state = SCANNING;
  selectorIndex = 0;
  listTop = 0;
  flaggedCount = 0;
  alertCount = 0;
  {
    RenderLock lock;
    findings.clear();
  }
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  startScan();
  requestUpdate();
}

void NetworkMonitorActivity::onExit() {
  Activity::onExit();
  WiFi.scanDelete();
  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_OFF);
}

// ---- scan ----

void NetworkMonitorActivity::startScan() {
  state = SCANNING;
  selectorIndex = 0;
  listTop = 0;
  {
    RenderLock lock;
    findings.clear();
  }
  WiFi.scanDelete();
  WiFi.scanNetworks(true);  // async
}

void NetworkMonitorActivity::processScanResults() {
  const int16_t result = WiFi.scanComplete();
  if (result == WIFI_SCAN_RUNNING) return;

  std::vector<recon::netmon::ApInfo> aps;
  if (result > 0) {
    aps.reserve(result);
    for (int i = 0; i < result; i++) {
      recon::netmon::ApInfo ap;
      ap.ssid = WiFi.SSID(i).c_str();  // empty stays empty: hidden is not grouped
      ap.channel = static_cast<uint8_t>(WiFi.channel(i));
      ap.rssi = static_cast<int8_t>(WiFi.RSSI(i));
      ap.authMode = static_cast<uint8_t>(WiFi.encryptionType(i));
      const uint8_t* bytes = WiFi.BSSID(i);
      if (bytes) {
        std::memcpy(ap.bssid.data(), bytes, ap.bssid.size());
      } else {
        ap.bssid.fill(0);
      }
      aps.push_back(std::move(ap));
    }
  }
  WiFi.scanDelete();

  std::vector<recon::netmon::Finding> classified = recon::netmon::analyzeScan(aps);
  // Surface the sharpest threats first, then strongest signal within a tier.
  std::sort(classified.begin(), classified.end(), [](const recon::netmon::Finding& a, const recon::netmon::Finding& b) {
    const int sa = recon::netmon::severity(a.threat);
    const int sb = recon::netmon::severity(b.threat);
    if (sa != sb) return sa > sb;
    return a.rssi > b.rssi;
  });
  const int flagged = recon::netmon::countFlagged(classified);
  const int alerts = recon::netmon::countAlerts(classified);

  {
    RenderLock lock;
    findings.swap(classified);
    flaggedCount = flagged;
    alertCount = alerts;
    if (selectorIndex >= static_cast<int>(findings.size())) selectorIndex = 0;
  }
  state = LIST;
  requestUpdate();
}

const char* NetworkMonitorActivity::encryptionLabel(uint8_t authMode) const {
  switch (authMode) {
    case WIFI_AUTH_OPEN:
      return "Open";
    case WIFI_AUTH_WEP:
      return "WEP";
    case WIFI_AUTH_WPA_PSK:
      return "WPA";
    case WIFI_AUTH_WPA2_PSK:
      return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK:
      return "WPA/2";
    case WIFI_AUTH_WPA3_PSK:
      return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK:
      return "WPA2/3";
    default:
      return "?";
  }
}

// ---- loop ----

void NetworkMonitorActivity::loop() {
  if (state == SCANNING) {
    processScanResults();
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
    return;
  }

  // LIST. X4C input map: the two side keys scroll the list, and the bottom
  // Left/Right keys mirror them as extra up/down (otherwise unused on this
  // screen). The remaining bottom keys are discrete actions (Back=exit,
  // Confirm=rescan). Scroll never uses ButtonNavigator (it auto-repeats and
  // would bind Left/Right to jumps). All swap-aware.
  const int count = static_cast<int>(findings.size());
  const bool swap = mappedInput.isNavDirectionSwapped();
  const auto scrollNext = swap ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
  const auto scrollPrev = swap ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
  const auto scrollNextAlt = swap ? MappedInputManager::Button::Left : MappedInputManager::Button::Right;
  const auto scrollPrevAlt = swap ? MappedInputManager::Button::Right : MappedInputManager::Button::Left;

  if (count > 0 && (mappedInput.wasReleased(scrollNext) || mappedInput.wasReleased(scrollNextAlt))) {
    selectorIndex = ButtonNavigator::nextIndex(selectorIndex, count);
    requestUpdate();
  }
  if (count > 0 && (mappedInput.wasReleased(scrollPrev) || mappedInput.wasReleased(scrollPrevAlt))) {
    selectorIndex = ButtonNavigator::previousIndex(selectorIndex, count);
    requestUpdate();
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    startScan();
    requestUpdate();
    return;
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
}

// ---- render ----

void NetworkMonitorActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();

  renderer.clearScreen();

  if (state == SCANNING) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Network Monitor");
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, tr(STR_SCANNING));
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  char subtitle[48];
  snprintf(subtitle, sizeof(subtitle), "%d APs  %d flagged  !%d alert", static_cast<int>(findings.size()), flaggedCount,
           alertCount);
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Network Monitor", subtitle);

  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;

  if (findings.empty()) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, tr(STR_NO_ENTRIES));
  } else {
    recon::drawScrollList(
        renderer, contentTop, contentHeight, static_cast<int>(findings.size()), listTop, selectorIndex,
        [this](int i) {
          const recon::netmon::Finding& f = findings[i];
          std::string title = f.ssid.empty() ? "(hidden)" : f.ssid;
          if (f.threat != recon::netmon::Threat::None) {
            title += "  ** ";
            title += recon::netmon::threatName(f.threat);
          }
          return title;
        },
        [this](int i) {
          const recon::netmon::Finding& f = findings[i];
          char mac[18];
          recon::macToString(f.bssid.data(), mac, sizeof(mac));
          return std::string(mac) + "  Ch" + std::to_string(f.channel) + "  " + std::to_string(f.rssi) + "dBm  " +
                 encryptionLabel(f.authMode);
        });
  }

  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), "Rescan", "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
