#include "SecuritySweepActivity.h"

#include <BlePageTurner.h>
#include <EpdFontFamily.h>
#include <I18n.h>
#include <NimBLEDevice.h>
#include <NimBLEScan.h>
#include <WiFi.h>

#include <atomic>
#include <cassert>
#include <cstdio>
#include <string>
#include <vector>

#include "MappedInputManager.h"
#include "ReconHelpers.h"
#include "ReconListView.h"
#include "TrackerDetect.h"
#include "activities/RenderLock.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "util/ButtonNavigator.h"

namespace {
// Set on the NimBLE host task when an advert arrives; read on the main loop only
// as a liveness hint. getResults() is read after the scan is stopped.
std::atomic<bool> g_sweepResultsPending{false};

class SweepScanObserver : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice*) override {
    g_sweepResultsPending.store(true, std::memory_order_relaxed);
  }
};
SweepScanObserver g_sweepObserver;

std::string serviceUuids(const NimBLEAdvertisedDevice* adv) {
  std::string out;
  const uint8_t count = adv->getServiceUUIDCount();
  for (uint8_t i = 0; i < count; i++) out += adv->getServiceUUID(i).toString();
  return out;
}

const char* severityLabel(recon::sweep::Severity severity) {
  switch (severity) {
    case recon::sweep::Severity::Critical:
      return "CRITICAL";
    case recon::sweep::Severity::Warning:
      return "WARNING";
    case recon::sweep::Severity::Info:
    default:
      return "INFO";
  }
}
}  // namespace

using recon::sweep::Severity;
using recon::trackers::identifyTracker;
using recon::trackers::TrackerType;
using recon::trackers::trackerTypeName;

// ---- radio handoff ----

bool SecuritySweepActivity::radioReleased() const {
  const bleturner::Status status = bleturner::status();
  if (!status.compiledIn) return true;
  return !status.running && !status.starting && !status.stopping && !status.connecting;
}

// ---- lifecycle ----

void SecuritySweepActivity::resetSweepState() {
  findings.clear();
  selectorIndex = 0;
  listTop = 0;
  camCount = 0;
  hiddenApCount = 0;
  trackerCount = 0;
  skimmerCount = 0;
  radioError = false;
  scanPhase = 0;
}

void SecuritySweepActivity::onEnter() {
  Activity::onEnter();
  state = READY;
  bleInitialized = false;
  resetSweepState();
  requestUpdate();
}

void SecuritySweepActivity::onExit() {
  Activity::onExit();
  assert(RenderLock::peek() && "onExit must run under the render lock");
  WiFi.scanDelete();
  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_OFF);
  if (bleInitialized) {
    NimBLEDevice::getScan()->stop();
    NimBLEDevice::deinit(true);
    bleInitialized = false;
  }
}

// ---- findings ----

void SecuritySweepActivity::addFinding(const std::string& text, Severity severity) {
  if (static_cast<int>(findings.size()) >= MAX_FINDINGS) return;
  findings.push_back(Finding{text, severity});
}

// ---- sweep phases ----

void SecuritySweepActivity::startSweep() {
  resetSweepState();
  state = SCANNING;
  requestUpdate();
}

void SecuritySweepActivity::startWifiScan() {
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  WiFi.scanDelete();
  WiFi.scanNetworks(true, true);  // async, show_hidden
}

bool SecuritySweepActivity::processWifiScan() {
  const int16_t result = WiFi.scanComplete();
  if (result == WIFI_SCAN_RUNNING) return false;

  if (result > 0) {
    for (int i = 0; i < result; i++) {
      const std::string ssid = WiFi.SSID(i).c_str();
      const int channel = WiFi.channel(i);
      if (ssid.empty()) {
        char mac[18] = "unknown";
        const uint8_t* bytes = WiFi.BSSID(i);
        if (bytes) recon::macToString(bytes, mac, sizeof(mac));
        char buf[80];
        snprintf(buf, sizeof(buf), "Hidden AP: %s ch%d %ddBm", mac, channel, static_cast<int>(WiFi.RSSI(i)));
        addFinding(buf, Severity::Warning);
        hiddenApCount++;
      } else if (const char* brand = recon::sweep::cameraBrandForSsid(ssid)) {
        char buf[96];
        snprintf(buf, sizeof(buf), "Camera? %.40s [%s] ch%d", ssid.c_str(), brand, channel);
        addFinding(buf, Severity::Warning);
        camCount++;
      }
    }
  }
  WiFi.scanDelete();
  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_OFF);
  return true;
}

void SecuritySweepActivity::startBleScan() {
  NimBLEScan* scan = NimBLEDevice::getScan();
  scan->setActiveScan(true);
  scan->setInterval(100);
  scan->setWindow(99);
  scan->setMaxResults(MAX_FINDINGS);
  scan->setScanCallbacks(&g_sweepObserver, true);
  scan->setDuplicateFilter(0);
  scan->clearResults();
  g_sweepResultsPending.store(false, std::memory_order_relaxed);
  bleScanStart = millis();
  scan->start(0, false, true);  // forever, non-blocking; stopped after BLE_SCAN_MS
}

void SecuritySweepActivity::harvestBleScan() {
  NimBLEScan* scan = NimBLEDevice::getScan();
  scan->stop();
  const NimBLEScanResults results = scan->getResults();
  const int count = results.getCount();
  for (int i = 0; i < count; i++) {
    const NimBLEAdvertisedDevice* adv = results.getDevice(i);
    if (!adv) continue;
    const std::string mac = adv->getAddress().toString();
    const int rssi = adv->getRSSI();
    const std::string svc = serviceUuids(adv);

    TrackerType type;
    if (adv->haveManufacturerData()) {
      const std::string mf = adv->getManufacturerData();
      type = identifyTracker(reinterpret_cast<const uint8_t*>(mf.data()), mf.size(), svc);
    } else {
      type = identifyTracker(nullptr, 0, svc);
    }
    if (type != TrackerType::None) {
      char buf[96];
      snprintf(buf, sizeof(buf), "Tracker: %s [%s] %ddBm", trackerTypeName(type), mac.c_str(), rssi);
      addFinding(buf, Severity::Critical);
      trackerCount++;
    }

    uint8_t bytes[6] = {};
    unsigned int v[6];
    if (mac.size() >= 17 &&
        sscanf(mac.c_str(), "%02x:%02x:%02x:%02x:%02x:%02x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) == 6) {
      for (int b = 0; b < 6; b++) bytes[b] = static_cast<uint8_t>(v[b]);
      if (recon::sweep::isSkimmerOui(bytes)) {
        char buf[80];
        snprintf(buf, sizeof(buf), "Skimmer OUI: %s %ddBm", mac.c_str(), rssi);
        addFinding(buf, Severity::Critical);
        skimmerCount++;
      }
    }
  }
  scan->clearResults();
  NimBLEDevice::deinit(true);
  bleInitialized = false;
}

// ---- loop ----

void SecuritySweepActivity::loop() {
  switch (state) {
    case READY:
      if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
        finish();
        return;
      }
      if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) startSweep();
      return;

    case SCANNING: {
      if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {  // onExit tears down radios
        finish();
        return;
      }
      switch (scanPhase) {
        case 0:
          startWifiScan();
          scanPhase = 1;
          return;
        case 1:
          if (processWifiScan()) scanPhase = 2;
          return;
        case 2:
          if (!radioReleased()) return;  // wait for the BLE page turner to release the radio
          if (!NimBLEDevice::init("")) {
            radioError = true;
            state = RESULTS;
            selectorIndex = 0;
            requestUpdate();
            return;
          }
          bleInitialized = true;
          startBleScan();
          scanPhase = 3;
          return;
        case 3:
          if (millis() - bleScanStart >= BLE_SCAN_MS) {
            harvestBleScan();
            state = RESULTS;
            selectorIndex = 0;
            requestUpdate();
          }
          return;
      }
      return;
    }

    case RESULTS: {
      // X4C input map: side keys scroll, bottom Left/Right mirror as up/down,
      // Confirm re-runs the sweep, Back exits. All swap-aware; never
      // ButtonNavigator (it auto-repeats and would bind Left/Right).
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
        startSweep();
        return;
      }
      if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
      return;
    }
  }
}

// ---- render ----

void SecuritySweepActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const Rect headerRect{0, metrics.topPadding, pageWidth, metrics.headerHeight};

  renderer.clearScreen();

  if (state == READY) {
    GUI.drawHeader(renderer, headerRect, "Security Sweep");
    const int centerY = pageHeight / 2;
    renderer.drawCenteredText(UI_12_FONT_ID, centerY - 50, "Counter-surveillance sweep", true, EpdFontFamily::BOLD);
    renderer.drawCenteredText(SMALL_FONT_ID, centerY - 14, "WiFi cameras and hidden APs");
    renderer.drawCenteredText(SMALL_FONT_ID, centerY + 10, "BLE trackers and skimmers");
    renderer.drawCenteredText(UI_10_FONT_ID, centerY + 48, "Press Start to sweep (~10s).");
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Start", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == SCANNING) {
    GUI.drawHeader(renderer, headerRect, "Security Sweep");
    const char* phase = scanPhase <= 1 ? "WiFi: cameras and hidden APs" : "BLE: trackers and skimmers";
    renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2 - 16, phase);
    renderer.drawCenteredText(SMALL_FONT_ID, pageHeight / 2 + 20, scanPhase <= 1 ? "Phase 1 of 2" : "Phase 2 of 2");
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  // RESULTS
  const int total = camCount + hiddenApCount + trackerCount + skimmerCount;
  char subtitle[48];
  snprintf(subtitle, sizeof(subtitle), "%d threat%s found", total, total == 1 ? "" : "s");
  GUI.drawHeader(renderer, headerRect, "Sweep Complete", subtitle);

  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  char summary[80];
  snprintf(summary, sizeof(summary), "Cams %d  Hidden %d  Trackers %d  Skimmers %d", camCount, hiddenApCount,
           trackerCount, skimmerCount);
  renderer.drawText(SMALL_FONT_ID, metrics.contentSidePadding, contentTop, summary);
  if (radioError) {
    renderer.drawText(SMALL_FONT_ID, metrics.contentSidePadding, contentTop + renderer.getLineHeight(SMALL_FONT_ID) + 2,
                      "(BLE unavailable, WiFi only)");
  }

  const int listTopPx = contentTop + renderer.getLineHeight(SMALL_FONT_ID) + 10 +
                        (radioError ? renderer.getLineHeight(SMALL_FONT_ID) + 2 : 0);
  const int listHeight = pageHeight - listTopPx - metrics.buttonHintsHeight - metrics.verticalSpacing;

  if (findings.empty()) {
    renderer.drawCenteredText(UI_10_FONT_ID, listTopPx + listHeight / 2, "No threats detected");
  } else {
    recon::drawScrollList(
        renderer, listTopPx, listHeight, static_cast<int>(findings.size()), listTop, selectorIndex,
        [this](int i) { return findings[i].text; },
        [this](int i) { return std::string(severityLabel(findings[i].severity)); });
  }

  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), "Rescan", "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
