#include "SignalTriangulationActivity.h"

#include <EpdFontFamily.h>
#include <I18n.h>
#include <WiFi.h>

#include <cstdio>
#include <cstring>
#include <string>

#include "MappedInputManager.h"
#include "ReconListView.h"
#include "activities/RenderLock.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "util/ButtonNavigator.h"

namespace {
constexpr int kCircleRadius = 18;
constexpr int kCircleDiameter = kCircleRadius * 2;
}  // namespace

using recon::triangulation::analyzeReadings;
using recon::triangulation::averageRssi;
using recon::triangulation::kReadingCount;
using recon::triangulation::kSamplesPerReading;

// ---- lifecycle ----

void SignalTriangulationActivity::onEnter() {
  Activity::onEnter();
  state = SELECT_AP;
  apCount = 0;
  apIndex = 0;
  listTop = 0;
  initialScanning = false;
  scanning = false;
  resetReadings();
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  startInitialScan();
  requestUpdate();
}

void SignalTriangulationActivity::onExit() {
  Activity::onExit();
  // The framework already holds the render lock here, so the teardown touches no
  // array a repaint could be reading; taking another lock would deadlock.
  WiFi.scanDelete();
  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_OFF);
}

void SignalTriangulationActivity::resetReadings() {
  currentReading = 0;
  for (int i = 0; i < kReadingCount; i++) {
    readings[i].rssi = 0;
    readings[i].taken = false;
  }
}

// ---- scan ----

void SignalTriangulationActivity::startInitialScan() {
  initialScanning = true;
  apCount = 0;
  WiFi.scanDelete();
  WiFi.scanNetworks(true);  // async
}

void SignalTriangulationActivity::processInitialScan() {
  const int16_t result = WiFi.scanComplete();
  if (result == WIFI_SCAN_RUNNING) return;

  VisibleAp scratch[MAX_APS] = {};
  int n = 0;
  if (result > 0) {
    for (int i = 0; i < result && n < MAX_APS; i++) {
      VisibleAp& ap = scratch[n];
      const String ssid = WiFi.SSID(i);
      size_t len = ssid.length();
      if (len >= sizeof(ap.ssid)) len = sizeof(ap.ssid) - 1;
      memcpy(ap.ssid, ssid.c_str(), len);
      ap.ssid[len] = '\0';
      if (ap.ssid[0] == '\0') memcpy(ap.ssid, "(hidden)", 9);

      const uint8_t* bssid = WiFi.BSSID(i);
      if (bssid) {
        snprintf(ap.bssid, sizeof(ap.bssid), "%02X:%02X:%02X:%02X:%02X:%02X", bssid[0], bssid[1], bssid[2], bssid[3],
                 bssid[4], bssid[5]);
      } else {
        ap.bssid[0] = '\0';
      }
      ap.rssi = static_cast<int8_t>(WiFi.RSSI(i));
      ap.channel = static_cast<uint8_t>(WiFi.channel(i));
      n++;
    }
  }
  WiFi.scanDelete();

  // loop() runs without the render lock, so publish the new list to the
  // render-shared array under one short lock rather than filling it in place.
  {
    RenderLock lock;
    memcpy(apList, scratch, sizeof(VisibleAp) * static_cast<size_t>(n));
    apCount = n;
    if (apIndex >= apCount) apIndex = apCount > 0 ? apCount - 1 : 0;
  }
  initialScanning = false;
  requestUpdate();
}

void SignalTriangulationActivity::startReadingScan() {
  scanning = true;
  scanSamples = 0;
  rssiAccumulator = 0;
  WiFi.scanDelete();
  WiFi.scanNetworks(true);
}

void SignalTriangulationActivity::processReadingScan() {
  const int16_t result = WiFi.scanComplete();
  if (result == WIFI_SCAN_RUNNING) return;

  if (result > 0) {
    for (int i = 0; i < result; i++) {
      const uint8_t* bssid = WiFi.BSSID(i);
      if (!bssid) continue;
      char bssidStr[18];
      snprintf(bssidStr, sizeof(bssidStr), "%02X:%02X:%02X:%02X:%02X:%02X", bssid[0], bssid[1], bssid[2], bssid[3],
               bssid[4], bssid[5]);
      if (strcmp(bssidStr, targetBssid) == 0) {
        rssiAccumulator += WiFi.RSSI(i);
        scanSamples++;
        break;
      }
    }
  }
  WiFi.scanDelete();

  if (scanSamples >= kSamplesPerReading) {
    // Write the value before flagging the reading taken, and advance state last,
    // so a concurrent repaint never shows a point as taken before its RSSI is set.
    readings[currentReading].rssi = averageRssi(rssiAccumulator, scanSamples);
    readings[currentReading].taken = true;
    scanning = false;
    currentReading++;
    if (currentReading >= kReadingCount) state = RESULT;
    requestUpdate();
  } else {
    WiFi.scanNetworks(true);  // target not seen this pass; scan again
  }
}

// ---- input ----

void SignalTriangulationActivity::loop() {
  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
    if (state == TAKE_READINGS || state == RESULT) {
      state = SELECT_AP;
      scanning = false;
      WiFi.scanDelete();
      resetReadings();
      requestUpdate();
    } else {
      finish();
    }
    return;
  }

  if (state == SELECT_AP) {
    if (initialScanning) {
      processInitialScan();
      return;
    }
    const bool swap = mappedInput.isNavDirectionSwapped();
    const auto scrollNext = swap ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
    const auto scrollPrev = swap ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
    const auto rescanBtn = swap ? MappedInputManager::Button::Left : MappedInputManager::Button::Right;

    if (apCount > 0 && mappedInput.wasReleased(scrollNext)) {
      apIndex = ButtonNavigator::nextIndex(apIndex, apCount);
      requestUpdate();
    }
    if (apCount > 0 && mappedInput.wasReleased(scrollPrev)) {
      apIndex = ButtonNavigator::previousIndex(apIndex, apCount);
      requestUpdate();
    }
    if (mappedInput.wasReleased(rescanBtn)) {
      startInitialScan();
      requestUpdate();
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm) && apCount > 0) {
      memcpy(targetBssid, apList[apIndex].bssid, sizeof(targetBssid));
      memcpy(targetSsid, apList[apIndex].ssid, sizeof(targetSsid));
      state = TAKE_READINGS;
      resetReadings();
      scanning = false;
      requestUpdate();
    }
    return;
  }

  if (state == TAKE_READINGS) {
    if (scanning) {
      processReadingScan();
      return;
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm) && currentReading < kReadingCount) {
      startReadingScan();
      requestUpdate();
    }
    return;
  }
  // RESULT: only Back (handled above) acts.
}

// ---- render ----

void SignalTriangulationActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const int headerBottom = metrics.topPadding + metrics.headerHeight;
  const int pad = metrics.contentSidePadding;

  renderer.clearScreen();
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_SIGNAL_TRIANGULATION));

  if (state == SELECT_AP) {
    if (initialScanning) {
      renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, tr(STR_SCANNING));
      const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
      GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
      renderer.displayBuffer();
      return;
    }
    if (apCount == 0) {
      renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, "No APs found");
      const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "Rescan");
      GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
      renderer.displayBuffer();
      return;
    }
    const int contentTop = headerBottom + metrics.verticalSpacing;
    const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;
    recon::drawScrollList(
        renderer, contentTop, contentHeight, apCount, listTop, apIndex,
        [this](int i) { return std::string(apList[i].ssid); },
        [this](int i) {
          char buf[48];
          snprintf(buf, sizeof(buf), "%d dBm  Ch%d  %s", static_cast<int>(apList[i].rssi),
                   static_cast<int>(apList[i].channel), apList[i].bssid);
          return std::string(buf);
        });
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), tr(STR_SELECT), "", "Rescan");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == TAKE_READINGS) {
    char subtitle[52];
    snprintf(subtitle, sizeof(subtitle), "Target: %.33s", targetSsid);
    renderer.drawText(SMALL_FONT_ID, pad, headerBottom + 8, subtitle);

    int y = headerBottom + 32;
    if (scanning) {
      char msg[32];
      snprintf(msg, sizeof(msg), "Scanning... (%d/%d)", scanSamples, kSamplesPerReading);
      renderer.drawCenteredText(UI_10_FONT_ID, y, msg);
    } else if (currentReading < kReadingCount) {
      char instr[48];
      snprintf(instr, sizeof(instr), "Move to position %d, press OK", currentReading + 1);
      renderer.drawCenteredText(UI_10_FONT_ID, y, instr);
    }
    y += renderer.getTextHeight(UI_10_FONT_ID) + 16;

    for (int i = 0; i < kReadingCount; i++) {
      char line[40];
      if (readings[i].taken) {
        snprintf(line, sizeof(line), "Point %d: %d dBm", i + 1, static_cast<int>(readings[i].rssi));
      } else if (i == currentReading && scanning) {
        snprintf(line, sizeof(line), "Point %d: measuring...", i + 1);
      } else {
        snprintf(line, sizeof(line), "Point %d: (pending)", i + 1);
      }
      renderer.drawText(UI_10_FONT_ID, pad, y, line);
      y += renderer.getTextHeight(UI_10_FONT_ID) + 8;
    }

    const auto labels = (!scanning && currentReading < kReadingCount)
                            ? mappedInput.mapLabels(tr(STR_BACK), "Take Reading", "", "")
                            : mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  // RESULT
  const auto analysis = analyzeReadings(readings, kReadingCount);
  const int diagCenterX = pageWidth / 2;
  const int diagTop = headerBottom + 20;
  struct Pos {
    int x;
    int y;
  };
  const Pos pts[kReadingCount] = {
      {diagCenterX, diagTop + kCircleRadius},
      {diagCenterX - 70, diagTop + 90 + kCircleRadius},
      {diagCenterX + 70, diagTop + 90 + kCircleRadius},
  };
  renderer.drawLine(pts[0].x, pts[0].y, pts[1].x, pts[1].y);
  renderer.drawLine(pts[0].x, pts[0].y, pts[2].x, pts[2].y);
  renderer.drawLine(pts[1].x, pts[1].y, pts[2].x, pts[2].y);

  for (int i = 0; i < kReadingCount; i++) {
    const int cx = pts[i].x;
    const int cy = pts[i].y;
    const bool strongest = (i == analysis.strongest);
    if (strongest) {
      renderer.fillRect(cx - kCircleRadius, cy - kCircleRadius, kCircleDiameter, kCircleDiameter);
    } else {
      renderer.drawRect(cx - kCircleRadius, cy - kCircleRadius, kCircleDiameter, kCircleDiameter);
    }
    char num[3];
    snprintf(num, sizeof(num), "%d", i + 1);
    const int tw = renderer.getTextWidth(SMALL_FONT_ID, num);
    const int th = renderer.getTextHeight(SMALL_FONT_ID);
    renderer.drawText(SMALL_FONT_ID, cx - tw / 2, cy - th / 2, num, !strongest);
  }

  int y = diagTop + 90 + kCircleDiameter + 20;
  for (int i = 0; i < kReadingCount; i++) {
    char line[48];
    if (i == analysis.strongest) {
      snprintf(line, sizeof(line), "Point %d: %d dBm  << STRONGEST", i + 1, static_cast<int>(readings[i].rssi));
    } else if (i == analysis.weakest) {
      snprintf(line, sizeof(line), "Point %d: %d dBm  (weakest)", i + 1, static_cast<int>(readings[i].rssi));
    } else {
      snprintf(line, sizeof(line), "Point %d: %d dBm", i + 1, static_cast<int>(readings[i].rssi));
    }
    renderer.drawText(UI_10_FONT_ID, pad, y, line, true,
                      i == analysis.strongest ? EpdFontFamily::BOLD : EpdFontFamily::REGULAR);
    y += renderer.getTextHeight(UI_10_FONT_ID) + 6;
  }

  y += 8;
  char dir[40];
  snprintf(dir, sizeof(dir), "Direction: toward Point %d", analysis.strongest + 1);
  renderer.drawCenteredText(UI_10_FONT_ID, y, dir, true, EpdFontFamily::BOLD);

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
