#include "TrackerDetectorActivity.h"

#include <BlePageTurner.h>
#include <I18n.h>
#include <NimBLEDevice.h>
#include <NimBLEScan.h>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#include "MappedInputManager.h"
#include "ReconListView.h"
#include "activities/RenderLock.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "util/ButtonNavigator.h"

namespace {
constexpr unsigned long kFirstPaintMs = 1000;
constexpr unsigned long kStaleMs = 3600000;  // drop a tracker unseen for an hour

// Set on the NimBLE host task when an advert arrives; read on the main loop to
// decide when to harvest. getResults() is only read after the scan is stopped.
std::atomic<bool> g_scanResultsPending{false};

class ScanObserver : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice*) override { g_scanResultsPending.store(true, std::memory_order_relaxed); }
};
ScanObserver g_scanObserver;

std::string serviceUuids(const NimBLEAdvertisedDevice* adv) {
  std::string out;
  const uint8_t count = adv->getServiceUUIDCount();
  for (uint8_t i = 0; i < count; i++) out += adv->getServiceUUID(i).toString();
  return out;
}
}  // namespace

using recon::trackers::identifyTracker;
using recon::trackers::isFollower;
using recon::trackers::TrackerType;
using recon::trackers::trackerTypeName;

// ---- radio handoff ----

bool TrackerDetectorActivity::radioReleased() const {
  const bleturner::Status status = bleturner::status();
  if (!status.compiledIn) return true;
  return !status.running && !status.starting && !status.stopping && !status.connecting;
}

// ---- lifecycle ----

void TrackerDetectorActivity::onEnter() {
  Activity::onEnter();
  devices.clear();
  selectorIndex = 0;
  listTop = 0;
  alertCount = 0;
  scanning = false;
  scanInitialized = false;
  needsInit = true;
  radioError = false;
  requestUpdate();
}

void TrackerDetectorActivity::onExit() {
  Activity::onExit();
  assert(RenderLock::peek() && "onExit must run under the render lock");
  stopBleScan();
  if (scanInitialized) {
    NimBLEDevice::deinit(true);
    scanInitialized = false;
  }
}

// ---- scan ----

void TrackerDetectorActivity::startBleScan() {
  if (!scanInitialized) return;
  NimBLEScan* scan = NimBLEDevice::getScan();
  scan->setActiveScan(true);
  scan->setInterval(100);
  scan->setWindow(99);
  scan->setMaxResults(MAX_TRACKED);
  scan->setScanCallbacks(&g_scanObserver, true);
  scan->setDuplicateFilter(0);
  scan->clearResults();
  g_scanResultsPending.store(false, std::memory_order_relaxed);
  scanning = true;
  lastScanTime = millis();
  scan->start(0, false, true);  // forever, non-blocking
}

void TrackerDetectorActivity::stopBleScan() {
  if (!scanInitialized) return;
  NimBLEDevice::getScan()->stop();
  scanning = false;
}

void TrackerDetectorActivity::collectScanResults() {
  const unsigned long sinceLast = millis() - lastScanTime;
  const bool firstBatch = devices.empty() && g_scanResultsPending.load(std::memory_order_relaxed);
  if (sinceLast < (firstBatch ? kFirstPaintMs : SCAN_REFRESH_MS)) return;

  NimBLEScan* scan = NimBLEDevice::getScan();
  scan->stop();
  g_scanResultsPending.store(false, std::memory_order_relaxed);
  const NimBLEScanResults results = scan->getResults();
  const int count = results.getCount();
  const unsigned long now = millis();

  std::string selectedMac;
  if (selectorIndex >= 0 && selectorIndex < static_cast<int>(devices.size())) selectedMac = devices[selectorIndex].mac;

  std::vector<TrackerRecord> updated = devices;
  updated.reserve(MAX_TRACKED);
  for (int i = 0; i < count; i++) {
    const NimBLEAdvertisedDevice* adv = results.getDevice(i);
    if (!adv) continue;
    const std::string svc = serviceUuids(adv);
    TrackerType type;
    if (adv->haveManufacturerData()) {
      const std::string mf = adv->getManufacturerData();
      type = identifyTracker(reinterpret_cast<const uint8_t*>(mf.data()), mf.size(), svc);
    } else {
      type = identifyTracker(nullptr, 0, svc);
    }
    if (type == TrackerType::None) continue;

    const std::string mac = adv->getAddress().toString();
    const auto existing =
        std::find_if(updated.begin(), updated.end(), [&mac](const TrackerRecord& d) { return d.mac == mac; });
    if (existing != updated.end()) {
      existing->rssi = adv->getRSSI();
      existing->lastSeen = now;
      existing->type = type;
      if (existing->seenCount < 0xFF) existing->seenCount++;
    } else if (static_cast<int>(updated.size()) < MAX_TRACKED) {
      TrackerRecord record;
      record.mac = mac;
      record.type = type;
      record.rssi = adv->getRSSI();
      record.seenCount = 1;
      record.firstSeen = now;
      record.lastSeen = now;
      updated.push_back(std::move(record));
    }
  }

  // Drop trackers not seen within the stale window, then flag likely followers.
  updated.erase(std::remove_if(updated.begin(), updated.end(),
                               [now](const TrackerRecord& d) { return now - d.lastSeen > kStaleMs; }),
                updated.end());
  int alerts = 0;
  for (TrackerRecord& d : updated) {
    d.flagged = isFollower(d.seenCount, d.firstSeen, d.lastSeen);
    if (d.flagged) alerts++;
  }

  int nextSelector = 0;
  if (!selectedMac.empty()) {
    const auto sel = std::find_if(updated.begin(), updated.end(),
                                  [&selectedMac](const TrackerRecord& d) { return d.mac == selectedMac; });
    if (sel != updated.end())
      nextSelector = static_cast<int>(sel - updated.begin());
    else if (!updated.empty())
      nextSelector = std::min(selectorIndex, static_cast<int>(updated.size()) - 1);
  }
  {
    RenderLock lock;
    devices.swap(updated);
    selectorIndex = nextSelector;
    alertCount = alerts;
  }

  lastScanTime = millis();
  scan->start(0, false, true);
  requestUpdate();
}

// ---- input ----

void TrackerDetectorActivity::loop() {
  if (needsInit) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      finish();
      return;
    }
    if (!radioReleased()) return;
    needsInit = false;
    if (!NimBLEDevice::init("")) {
      radioError = true;
      requestUpdate();
      return;
    }
    scanInitialized = true;
    startBleScan();
    requestUpdate();
    return;
  }

  if (radioError) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
    return;
  }

  if (scanning && scanInitialized) collectScanResults();

  const int count = static_cast<int>(devices.size());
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
  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
}

// ---- render ----

void TrackerDetectorActivity::drawSpinnerView(const char* label) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_TRACKER_DETECTOR));
  renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2, label);
}

void TrackerDetectorActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;
  renderer.clearScreen();

  if (needsInit) {
    drawSpinnerView("Starting BLE...");
    renderer.displayBuffer();
    return;
  }
  if (radioError) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_TRACKER_DETECTOR));
    renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2, "BLE unavailable");
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  char subtitle[40];
  if (alertCount > 0) {
    snprintf(subtitle, sizeof(subtitle), "%zu trackers  !%d following", devices.size(), alertCount);
  } else {
    snprintf(subtitle, sizeof(subtitle), "%zu trackers", devices.size());
  }
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_TRACKER_DETECTOR),
                 subtitle);

  if (devices.empty()) {
    renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2, "Scanning...");
  } else {
    recon::drawScrollList(
        renderer, contentTop, contentHeight, static_cast<int>(devices.size()), listTop, selectorIndex,
        [this](int index) {
          const TrackerRecord& d = devices[index];
          return std::string(trackerTypeName(d.type)) + (d.flagged ? "  ** FOLLOWING" : "");
        },
        [this](int index) {
          const TrackerRecord& d = devices[index];
          char buf[64];
          snprintf(buf, sizeof(buf), "%s  %ddBm  x%u", d.mac.c_str(), d.rssi, static_cast<unsigned>(d.seenCount));
          return std::string(buf);
        });
  }
  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), "", "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
