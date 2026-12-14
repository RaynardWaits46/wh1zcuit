#include "WifiHeatMapActivity.h"

#include <HalStorage.h>
#include <I18n.h>
#include <WiFi.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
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

using recon::csvField;

// ---- lifecycle ----

void WifiHeatMapActivity::onEnter() {
  Activity::onEnter();
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  state = IDLE;
  currentReadings.clear();
  seenBssids.clear();
  totalDataPoints = 0;
  sampleCount = 0;
  selectorIndex = 0;
  listTop = 0;
  scanRequested = false;
  filename.clear();
  headerWriteFailed = false;
  maxPointsReached = false;
  writeError = false;
  requestUpdate();
}

void WifiHeatMapActivity::onExit() {
  Activity::onExit();
  stopLogging();
  WiFi.scanDelete();
  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_OFF);
}

// ---- logging ----

bool WifiHeatMapActivity::isBssidSeen(const std::string& bssid) const {
  return std::any_of(seenBssids.begin(), seenBssids.end(), [&bssid](const std::string& seen) { return seen == bssid; });
}

void WifiHeatMapActivity::startLogging() {
  Storage.mkdir("/recon", true);
  Storage.mkdir("/recon/heatmaps", true);
  char name[64];
  snprintf(name, sizeof(name), "/recon/heatmaps/heatmap_%lu.csv", millis());
  filename = name;

  if (!Storage.writeFile(filename.c_str(), "Sample,Timestamp_ms,BSSID,SSID,RSSI,Channel\n")) {
    headerWriteFailed = true;
    requestUpdate();
    return;
  }

  startTime = millis();
  lastScanTime = millis();
  state = LOGGING;
  WiFi.scanDelete();
  WiFi.scanNetworks(true);
  scanRequested = true;
}

void WifiHeatMapActivity::stopLogging() {
  if (state != LOGGING) return;
  WiFi.scanDelete();
  scanRequested = false;
}

void WifiHeatMapActivity::processScanResults() {
  const int16_t result = WiFi.scanComplete();
  if (result == WIFI_SCAN_RUNNING) return;
  scanRequested = false;
  if (result <= 0) {
    WiFi.scanDelete();
    lastScanTime = millis();
    return;
  }

  // Stop if the card can no longer be written (e.g. pulled mid-survey): without
  // this the survey would spin in LOGGING forever, logging nothing and never
  // hitting the point cap while preventAutoSleep keeps the device awake.
  HalFile f = Storage.open(filename.c_str(), O_WRONLY | O_CREAT | O_APPEND);
  if (!f) {
    writeError = true;
    stopLogging();
    state = SUMMARY;
    requestUpdate();
    return;
  }

  sampleCount++;
  const unsigned long now = millis();
  const int apCount = result < MAX_CURRENT ? result : MAX_CURRENT;

  // Build the display list off-screen; the render task reads currentReadings on
  // its own task, so publish with a single swap under the render lock.
  std::vector<ApReading> readings;
  readings.reserve(apCount);

  for (int i = 0; i < apCount; i++) {
    char bssidBuffer[18];
    recon::macToString(WiFi.BSSID(i), bssidBuffer, sizeof(bssidBuffer));
    const std::string bssid = bssidBuffer;
    const String rawSsid = WiFi.SSID(i);
    const std::string ssid = rawSsid.isEmpty() ? "(hidden)" : std::string(rawSsid.c_str());

    ApReading ap;
    ap.bssid = bssid;
    ap.ssid = ssid;
    ap.rssi = static_cast<int>(WiFi.RSSI(i));
    ap.channel = static_cast<int>(WiFi.channel(i));
    readings.push_back(std::move(ap));

    if (!isBssidSeen(bssid) && static_cast<int>(seenBssids.size()) < MAX_UNIQUE) seenBssids.push_back(bssid);

    if (totalDataPoints >= MAX_DATA_POINTS) {
      maxPointsReached = true;
      break;
    }
    char line[160];
    snprintf(line, sizeof(line), "%d,%lu,%s,%s,%d,%d\n", sampleCount, now, csvField(bssid).c_str(),
             csvField(rawSsid.isEmpty() ? "" : ssid).c_str(), readings.back().rssi, readings.back().channel);
    f.write(reinterpret_cast<const uint8_t*>(line), strlen(line));
    totalDataPoints++;
  }
  f.close();

  {
    RenderLock lock;
    currentReadings.swap(readings);
    // The list is rebuilt each sample and can shrink, so keep the cursor in range
    // or the viewport math renders a blank list until the next key press.
    const int count = static_cast<int>(currentReadings.size());
    if (selectorIndex >= count) selectorIndex = count > 0 ? count - 1 : 0;
  }

  WiFi.scanDelete();
  lastScanTime = millis();
  if (maxPointsReached) state = SUMMARY;
  requestUpdate();
}

// ---- loop ----

void WifiHeatMapActivity::loop() {
  if (state == LOGGING) {
    processScanResults();
    if (!scanRequested && WiFi.scanComplete() != WIFI_SCAN_RUNNING && millis() - lastScanTime >= SCAN_INTERVAL_MS) {
      WiFi.scanNetworks(true);
      scanRequested = true;
    }
  }

  const int count = static_cast<int>(currentReadings.size());
  buttonNavigator.onNext([this, count] {
    if (count > 0) {
      selectorIndex = ButtonNavigator::nextIndex(selectorIndex, count);
      requestUpdate();
    }
  });
  buttonNavigator.onPrevious([this, count] {
    if (count > 0) {
      selectorIndex = ButtonNavigator::previousIndex(selectorIndex, count);
      requestUpdate();
    }
  });

  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    if (state == IDLE) {
      startLogging();
    } else if (state == LOGGING) {
      stopLogging();
      state = SUMMARY;
    } else {
      finish();
      return;
    }
    requestUpdate();
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
    if (state == LOGGING) stopLogging();
    finish();
  }
}

// ---- render ----

void WifiHeatMapActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;

  renderer.clearScreen();

  if (state == IDLE) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "WiFi Heat Map");
    int y = contentTop + 20;
    if (headerWriteFailed) {
      renderer.drawCenteredText(UI_10_FONT_ID, y, "Error: could not write to SD card");
      renderer.drawCenteredText(UI_10_FONT_ID, y + 24, "Check card and try again");
    } else {
      renderer.drawCenteredText(UI_10_FONT_ID, y, "Walk around while logging RSSI");
      renderer.drawCenteredText(UI_10_FONT_ID, y + 24, "Data saved to SD card as CSV");
      renderer.drawCenteredText(UI_10_FONT_ID, y + 64, "Press OK to start");
    }
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Start", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == LOGGING) {
    char subtitle[40];
    snprintf(subtitle, sizeof(subtitle), "%d samples | %d points", sampleCount, totalDataPoints);
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Heat Map", subtitle);
    if (currentReadings.empty()) {
      renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, tr(STR_SCANNING));
    } else {
      recon::drawScrollList(
          renderer, contentTop, contentHeight, static_cast<int>(currentReadings.size()), listTop, selectorIndex,
          [this](int i) { return currentReadings[i].ssid; },
          [this](int i) {
            const ApReading& ap = currentReadings[i];
            char buf[48];
            snprintf(buf, sizeof(buf), "%s  %d dBm  Ch%d", ap.bssid.c_str(), ap.rssi, ap.channel);
            return std::string(buf);
          });
    }
    const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_DONE), "^", "v");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  // SUMMARY
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Heat Map - Summary");
  const unsigned long duration = (millis() - startTime) / 1000;
  int y = contentTop + 16;
  char buf[64];
  snprintf(buf, sizeof(buf), "Samples: %d", sampleCount);
  renderer.drawCenteredText(UI_10_FONT_ID, y, buf);
  snprintf(buf, sizeof(buf), "Data points: %d", totalDataPoints);
  renderer.drawCenteredText(UI_10_FONT_ID, y + 24, buf);
  snprintf(buf, sizeof(buf), "Unique APs: %d", static_cast<int>(seenBssids.size()));
  renderer.drawCenteredText(UI_10_FONT_ID, y + 48, buf);
  snprintf(buf, sizeof(buf), "Duration: %lus", duration);
  renderer.drawCenteredText(UI_10_FONT_ID, y + 72, buf);
  y += 104;
  if (writeError) {
    renderer.drawCenteredText(UI_10_FONT_ID, y, "Stopped: SD write failed");
    y += 24;
  } else if (maxPointsReached) {
    renderer.drawCenteredText(UI_10_FONT_ID, y, "Max samples reached");
    y += 24;
  }
  const size_t slash = filename.find_last_of('/');
  renderer.drawCenteredText(SMALL_FONT_ID, y, filename.c_str() + (slash == std::string::npos ? 0 : slash + 1));

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
