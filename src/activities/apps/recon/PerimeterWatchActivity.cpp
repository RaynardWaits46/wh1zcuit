#include "PerimeterWatchActivity.h"

#include <EpdFontFamily.h>
#include <HalStorage.h>
#include <I18n.h>
#include <WiFi.h>

#include <algorithm>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#include "MappedInputManager.h"
#include "ReconCsv.h"
#include "ReconHelpers.h"
#include "ReconListView.h"
#include "activities/RenderLock.h"
#include "components/UITheme.h"
#include "fontIds.h"

namespace {
constexpr uint32_t kBannerMs = 4000;

const char* encryptionString(const wifi_auth_mode_t type) {
  switch (type) {
    case WIFI_AUTH_OPEN:
      return tr(STR_PERIMETER_ENC_OPEN);
    case WIFI_AUTH_WEP:
      return tr(STR_PERIMETER_ENC_WEP);
    case WIFI_AUTH_WPA_PSK:
      return tr(STR_PERIMETER_ENC_WPA);
    case WIFI_AUTH_WPA2_PSK:
      return tr(STR_PERIMETER_ENC_WPA2);
    case WIFI_AUTH_WPA_WPA2_PSK:
      return tr(STR_PERIMETER_ENC_WPA_WPA2);
    case WIFI_AUTH_WPA3_PSK:
      return tr(STR_PERIMETER_ENC_WPA3);
    case WIFI_AUTH_WPA2_WPA3_PSK:
      return tr(STR_PERIMETER_ENC_WPA2_WPA3);
    default:
      return tr(STR_PERIMETER_ENC_OTHER);
  }
}

const char* displaySsid(const recon::PerimeterIntrusion& intrusion) {
  return intrusion.ssid.empty() ? tr(STR_PERIMETER_HIDDEN) : intrusion.ssid.c_str();
}
}  // namespace

void PerimeterWatchActivity::onEnter() {
  Activity::onEnter();
  intrusions.reserve(recon::MAX_PERIMETER_INTRUSIONS);
  {
    RenderLock lock;
    state = SETUP;
    baseline.clear();
    intrusions.clear();
    reportIndex = 0;
    listTop = 0;
    baselineReady = false;
    baselineOverflow = false;
    intrusionOverflow = false;
    scanInProgress = false;
    scanFailed = false;
    baselineCapturedMs = 0;
    watchStartMs = 0;
    lastScanMs = 0;
    lastUiUpdateMs = 0;
    bannerMsg.clear();
    bannerUntilMs = 0;
  }
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  startBaselineScan();
}

void PerimeterWatchActivity::onExit() {
  Activity::onExit();
  WiFi.scanDelete();
  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_OFF);
  scanInProgress = false;
}

void PerimeterWatchActivity::startBaselineScan() {
  scanPurpose = BASELINE_SCAN;
  WiFi.scanDelete();
  WiFi.scanNetworks(true, true);  // async, include hidden networks
  {
    RenderLock lock;
    state = SETUP;
    baseline.clear();
    intrusions.clear();
    reportIndex = 0;
    listTop = 0;
    baselineReady = false;
    baselineOverflow = false;
    intrusionOverflow = false;
    scanFailed = false;
    scanInProgress = true;
    bannerMsg.clear();
    bannerUntilMs = 0;
  }
  requestUpdate();
}

void PerimeterWatchActivity::startWatchScan() {
  scanPurpose = WATCH_SCAN;
  WiFi.scanDelete();
  WiFi.scanNetworks(true, true);  // async, include hidden networks
  {
    RenderLock lock;
    scanInProgress = true;
  }
  requestUpdate();
}

void PerimeterWatchActivity::processScanResults() {
  const int16_t result = WiFi.scanComplete();
  if (result == WIFI_SCAN_RUNNING) return;
  if (result == WIFI_SCAN_FAILED) {
    WiFi.scanDelete();
    const uint32_t nowMs = static_cast<uint32_t>(millis());
    {
      RenderLock lock;
      scanInProgress = false;
      scanFailed = true;
      if (scanPurpose == BASELINE_SCAN) {
        baselineReady = false;
      } else {
        lastScanMs = nowMs;
      }
    }
    requestUpdate();
    return;
  }

  std::vector<recon::PerimeterObservation> found;
  if (result > 0) {
    found.reserve(result);
    for (int i = 0; i < result; i++) {
      recon::PerimeterObservation observed;
      observed.ssid = WiFi.SSID(i).c_str();
      observed.rssi = WiFi.RSSI(i);
      observed.channel = static_cast<uint8_t>(WiFi.channel(i));
      observed.encType = static_cast<uint8_t>(WiFi.encryptionType(i));
      const uint8_t* bssid = WiFi.BSSID(i);
      if (!bssid) continue;
      char mac[18];
      recon::macToString(bssid, mac, sizeof(mac));
      observed.bssid = mac;
      found.push_back(std::move(observed));
    }
  }
  WiFi.scanDelete();
  const uint32_t nowMs = static_cast<uint32_t>(millis());

  if (scanPurpose == BASELINE_SCAN) {
    recon::PerimeterBaseline captured = recon::capturePerimeterBaseline(found);
    {
      RenderLock lock;
      baseline.swap(captured.bssids);
      baselineOverflow = captured.overflow;
      baselineCapturedMs = nowMs;
      baselineReady = true;
      scanFailed = false;
      scanInProgress = false;
    }
  } else {
    {
      RenderLock lock;
      if (state == WATCHING) {
        intrusionOverflow |= recon::appendPerimeterIntrusions(found, baseline, intrusions, nowMs);
      }
      lastScanMs = nowMs;
      scanFailed = false;
      scanInProgress = false;
    }
  }
  requestUpdate();
}

void PerimeterWatchActivity::saveToCsv() {
  std::vector<recon::PerimeterIntrusion> snapshot;
  {
    RenderLock lock;
    snapshot = intrusions;
  }

  Storage.mkdir("/recon", true);
  char filename[48];
  snprintf(filename, sizeof(filename), "/recon/perimeter_watch_%lu.csv", millis());

  String csv;
  csv.reserve(128 + snapshot.size() * 96);
  csv += recon::csvField(tr(STR_PERIMETER_CSV_BSSID)).c_str();
  csv += ",";
  csv += recon::csvField(tr(STR_PERIMETER_CSV_SSID)).c_str();
  csv += ",";
  csv += recon::csvField(tr(STR_PERIMETER_CSV_RSSI)).c_str();
  csv += ",";
  csv += recon::csvField(tr(STR_PERIMETER_CSV_FIRST_SEEN)).c_str();
  csv += "\n";

  for (const recon::PerimeterIntrusion& intrusion : snapshot) {
    csv += recon::csvField(intrusion.bssid).c_str();
    csv += ",";
    csv += recon::csvField(intrusion.ssid).c_str();
    csv += ",";
    csv += String(intrusion.rssi);
    csv += ",";
    csv += String(static_cast<unsigned long>(intrusion.firstSeenMs));
    csv += "\n";
  }

  const bool saved = Storage.writeFile(filename, csv);
  {
    RenderLock lock;
    bannerMsg = saved ? tr(STR_PERIMETER_CSV_SAVED) : tr(STR_PERIMETER_CSV_FAILED);
    bannerUntilMs = static_cast<uint32_t>(millis()) + kBannerMs;
  }
  requestUpdate();
}

void PerimeterWatchActivity::loop() {
  if (scanInProgress) processScanResults();

  State currentState;
  bool ready;
  bool scanning;
  int count;
  uint32_t lastScanSnapshot;
  {
    RenderLock lock;
    currentState = state;
    ready = baselineReady;
    scanning = scanInProgress;
    count = static_cast<int>(intrusions.size());
    lastScanSnapshot = lastScanMs;
  }

  if (currentState == SETUP) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      finish();
      return;
    }
    const bool swap = mappedInput.isNavDirectionSwapped();
    const auto rescanButton = swap ? MappedInputManager::Button::Left : MappedInputManager::Button::Right;
    if (!scanning && mappedInput.wasReleased(rescanButton)) {
      startBaselineScan();
      return;
    }
    if (!scanning && ready && mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
      const uint32_t nowMs = static_cast<uint32_t>(millis());
      {
        RenderLock lock;
        intrusions.clear();
        intrusionOverflow = false;
        state = WATCHING;
        watchStartMs = nowMs;
        lastScanMs = nowMs;
        lastUiUpdateMs = nowMs;
      }
      requestUpdate();
    }
    return;
  }

  if (currentState == WATCHING) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back) ||
        mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
      RenderLock lock;
      state = REPORT;
      reportIndex = 0;
      listTop = 0;
      lock.unlock();
      requestUpdate();
      return;
    }

    const uint32_t nowMs = static_cast<uint32_t>(millis());
    if (!scanning && static_cast<uint32_t>(nowMs - lastScanSnapshot) >= SCAN_INTERVAL_MS) startWatchScan();
    if (static_cast<uint32_t>(nowMs - lastUiUpdateMs) >= WATCH_REFRESH_MS) {
      lastUiUpdateMs = nowMs;
      requestUpdate();
    }
    return;
  }

  if (currentState == DETAIL) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      RenderLock lock;
      state = REPORT;
      lock.unlock();
      requestUpdate();
    }
    return;
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
    finish();
    return;
  }

  const bool swap = mappedInput.isNavDirectionSwapped();
  const auto scrollNext = swap ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
  const auto scrollPrev = swap ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
  const auto rearmButton = swap ? MappedInputManager::Button::Right : MappedInputManager::Button::Left;
  const auto resumeButton = swap ? MappedInputManager::Button::Left : MappedInputManager::Button::Right;
  if (mappedInput.wasReleased(scrollNext) && count > 0) {
    RenderLock lock;
    reportIndex = reportIndex + 1 < count ? reportIndex + 1 : 0;
    lock.unlock();
    requestUpdate();
  }
  if (mappedInput.wasReleased(scrollPrev) && count > 0) {
    RenderLock lock;
    reportIndex = reportIndex > 0 ? reportIndex - 1 : count - 1;
    lock.unlock();
    requestUpdate();
  }
  if (mappedInput.wasReleased(rearmButton) && !scanning) {
    startBaselineScan();
    return;
  }
  if (mappedInput.wasReleased(resumeButton) && !scanning) {
    RenderLock lock;
    state = WATCHING;
    lock.unlock();
    requestUpdate();
    return;
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    if (mappedInput.getHeldTime() >= 500) {
      saveToCsv();
    } else if (count > 0) {
      RenderLock lock;
      if (reportIndex >= 0 && reportIndex < static_cast<int>(intrusions.size())) {
        detailEntry = intrusions[reportIndex];
        state = DETAIL;
      }
      lock.unlock();
      requestUpdate();
    }
  }
}

void PerimeterWatchActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  renderer.clearScreen();

  if (state == SETUP) {
    char subtitle[96];
    if (!baselineReady) {
      snprintf(subtitle, sizeof(subtitle), "%s",
               scanFailed ? tr(STR_PERIMETER_SCAN_FAILED) : tr(STR_PERIMETER_BASELINE_SCANNING));
    } else if (baselineOverflow) {
      snprintf(subtitle, sizeof(subtitle), "%s", tr(STR_PERIMETER_BASELINE_OVERFLOW));
    } else if (baseline.size() >= recon::MAX_PERIMETER_BASELINE) {
      snprintf(subtitle, sizeof(subtitle), "%s", tr(STR_PERIMETER_BASELINE_LIMIT));
    } else {
      subtitle[0] = '\0';
    }
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_PERIMETER_TITLE),
                   subtitle);
    char value[80];
    snprintf(value, sizeof(value), tr(STR_PERIMETER_BASELINE_COUNT), static_cast<unsigned>(baseline.size()));
    renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2 - 28, value, true, EpdFontFamily::BOLD);
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2 + 12,
                              baselineReady ? tr(STR_PERIMETER_ARM_HINT)
                              : scanFailed  ? tr(STR_PERIMETER_RESCAN_BASELINE_HINT)
                                            : tr(STR_PERIMETER_WAIT_HINT));
    renderer.drawCenteredText(SMALL_FONT_ID, pageHeight / 2 + 42, tr(STR_PERIMETER_SESSION_NOTE));
    const auto labels = mappedInput.mapLabels(tr(STR_EXIT), baselineReady ? tr(STR_PERIMETER_ARM) : "", "",
                                              scanInProgress ? "" : tr(STR_PERIMETER_RESCAN));
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == WATCHING) {
    const uint32_t nowMs = static_cast<uint32_t>(millis());
    const uint32_t elapsedSeconds = static_cast<uint32_t>(nowMs - watchStartMs) / 1000;
    const uint32_t scanElapsed = static_cast<uint32_t>(nowMs - lastScanMs);
    uint32_t nextScan = scanElapsed < SCAN_INTERVAL_MS ? (SCAN_INTERVAL_MS - scanElapsed) / 1000 : 0;
    nextScan = (nextScan + 2) / 5 * 5;  // round to the 5s UI refresh cadence so it steps cleanly
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_PERIMETER_TITLE),
                   tr(STR_PERIMETER_WATCHING));
    char value[96];
    snprintf(value, sizeof(value), tr(STR_PERIMETER_ELAPSED), static_cast<unsigned long>(elapsedSeconds));
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2 - 72, value);
    snprintf(value, sizeof(value), tr(STR_PERIMETER_BASELINE_COUNT), static_cast<unsigned>(baseline.size()));
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2 - 32, value);
    snprintf(value, sizeof(value), tr(STR_PERIMETER_INTRUSION_COUNT), static_cast<unsigned>(intrusions.size()));
    renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2 + 8, value, true, EpdFontFamily::BOLD);
    snprintf(value, sizeof(value), scanInProgress ? tr(STR_PERIMETER_SCAN_RUNNING) : tr(STR_PERIMETER_NEXT_SCAN),
             static_cast<unsigned long>(nextScan));
    renderer.drawCenteredText(SMALL_FONT_ID, pageHeight / 2 + 48, value);
    renderer.drawCenteredText(SMALL_FONT_ID, pageHeight / 2 + 74, tr(STR_PERIMETER_SESSION_NOTE));
    if (baselineOverflow || baseline.size() >= recon::MAX_PERIMETER_BASELINE || intrusionOverflow ||
        intrusions.size() >= recon::MAX_PERIMETER_INTRUSIONS) {
      snprintf(value, sizeof(value), tr(STR_PERIMETER_LIMIT_NOTICE), static_cast<unsigned>(baseline.size()),
               static_cast<unsigned>(intrusions.size()));
      renderer.drawCenteredText(SMALL_FONT_ID, pageHeight / 2 + 98, value);
    }
    if (baselineOverflow || intrusionOverflow) {
      renderer.drawCenteredText(SMALL_FONT_ID, pageHeight / 2 + 118, tr(STR_PERIMETER_OVERFLOW_NOTICE));
    } else if (scanFailed) {
      renderer.drawCenteredText(SMALL_FONT_ID, pageHeight / 2 + 98, tr(STR_PERIMETER_SCAN_FAILED));
    }
    const auto labels = mappedInput.mapLabels(tr(STR_PERIMETER_STOP), tr(STR_PERIMETER_REPORT), "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == DETAIL) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_PERIMETER_TITLE));
    const int left = metrics.contentSidePadding;
    int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 8;
    constexpr int lineHeight = 48;
    auto drawField = [&](const char* label, const char* text) {
      renderer.drawText(SMALL_FONT_ID, left, y, label, true, EpdFontFamily::BOLD);
      renderer.drawText(UI_10_FONT_ID, left, y + 18, text);
      y += lineHeight;
    };
    char value[96];
    drawField(tr(STR_PERIMETER_FIELD_SSID), displaySsid(detailEntry));
    drawField(tr(STR_PERIMETER_FIELD_BSSID), detailEntry.bssid.c_str());
    snprintf(value, sizeof(value), tr(STR_PERIMETER_RSSI_FORMAT), static_cast<int>(detailEntry.rssi));
    drawField(tr(STR_PERIMETER_FIELD_RSSI), value);
    snprintf(value, sizeof(value), tr(STR_PERIMETER_CHANNEL_ENC_FORMAT), static_cast<unsigned>(detailEntry.channel),
             encryptionString(static_cast<wifi_auth_mode_t>(detailEntry.encType)));
    drawField(tr(STR_PERIMETER_FIELD_CHANNEL_ENC), value);
    snprintf(value, sizeof(value), tr(STR_PERIMETER_AGE_FORMAT),
             static_cast<unsigned long>(static_cast<uint32_t>(detailEntry.firstSeenMs - watchStartMs) / 1000));
    drawField(tr(STR_PERIMETER_FIELD_FIRST_SEEN), value);
    renderer.drawText(SMALL_FONT_ID, left, y, tr(STR_PERIMETER_DETAIL_HONESTY));
    renderer.drawText(SMALL_FONT_ID, left, y + 18, tr(STR_PERIMETER_RSSI_NOTE));
    renderer.drawText(SMALL_FONT_ID, left, y + 36, tr(STR_PERIMETER_SESSION_NOTE));
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  const uint32_t nowMs = static_cast<uint32_t>(millis());
  char subtitle[96];
  if (!bannerMsg.empty() && nowMs < bannerUntilMs) {
    snprintf(subtitle, sizeof(subtitle), "%s", bannerMsg.c_str());
  } else {
    snprintf(subtitle, sizeof(subtitle), tr(STR_PERIMETER_REPORT_HEADER), static_cast<unsigned>(baseline.size()),
             static_cast<unsigned long>(static_cast<uint32_t>(nowMs - baselineCapturedMs) / 1000),
             static_cast<unsigned>(intrusions.size()));
  }
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_PERIMETER_TITLE),
                 subtitle);
  int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;
  if (!intrusions.empty()) {
    renderer.drawText(SMALL_FONT_ID, metrics.contentSidePadding, contentTop, tr(STR_PERIMETER_SCROLL_HINT));
    contentTop += 22;
    contentHeight -= 22;
  }
  const bool atLimit = baselineOverflow || baseline.size() >= recon::MAX_PERIMETER_BASELINE || intrusionOverflow ||
                       intrusions.size() >= recon::MAX_PERIMETER_INTRUSIONS;
  if (atLimit) {
    char limitNote[80];
    snprintf(limitNote, sizeof(limitNote), tr(STR_PERIMETER_LIMIT_NOTICE), static_cast<unsigned>(baseline.size()),
             static_cast<unsigned>(intrusions.size()));
    renderer.drawText(SMALL_FONT_ID, metrics.contentSidePadding, contentTop, limitNote);
    contentTop += 22;
    contentHeight -= 22;
  }
  if (baselineOverflow || intrusionOverflow) {
    renderer.drawText(SMALL_FONT_ID, metrics.contentSidePadding, contentTop, tr(STR_PERIMETER_OVERFLOW_NOTICE));
    contentTop += 22;
    contentHeight -= 22;
  } else if (scanFailed) {
    renderer.drawText(SMALL_FONT_ID, metrics.contentSidePadding, contentTop, tr(STR_PERIMETER_SCAN_FAILED));
    contentTop += 22;
    contentHeight -= 22;
  }
  if (intrusions.empty()) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, tr(STR_PERIMETER_NO_NEW_APS));
  } else {
    recon::drawScrollList(
        renderer, contentTop, contentHeight, static_cast<int>(intrusions.size()), listTop, reportIndex,
        [this](int index) { return std::string(displaySsid(intrusions[index])); },
        [this, nowMs](int index) {
          const recon::PerimeterIntrusion& entry = intrusions[index];
          char line[96];
          snprintf(line, sizeof(line), tr(STR_PERIMETER_ROW_FORMAT), entry.bssid.c_str(), static_cast<int>(entry.rssi),
                   static_cast<unsigned long>(static_cast<uint32_t>(nowMs - entry.firstSeenMs) / 1000));
          return std::string(line);
        });
  }
  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), scanInProgress ? "" : tr(STR_PERIMETER_REARM),
                                            scanInProgress ? "" : tr(STR_PERIMETER_RESUME));
  GUI.drawButtonHints(renderer, labels.btn1, tr(STR_PERIMETER_SELECT_HOLD_CSV), labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
