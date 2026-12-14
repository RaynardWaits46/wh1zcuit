#include "BleProximityActivity.h"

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

// This only signals a possible result batch; scan data is read after stopping the host scan.
std::atomic<bool> g_scanResultsPending{false};

class ScanObserver : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice*) override { g_scanResultsPending.store(true, std::memory_order_relaxed); }
};

ScanObserver g_scanObserver;
}  // namespace

bool BleProximityActivity::radioReleased() const {
  const bleturner::Status status = bleturner::status();
  if (!status.compiledIn) return true;
  return !status.running && !status.starting && !status.stopping && !status.connecting;
}

void BleProximityActivity::onEnter() {
  Activity::onEnter();
  devices.reserve(MAX_DEVICES);
  devices.clear();
  selectorIndex = 0;
  listTop = 0;
  scanning = false;
  scanInitialized = false;
  needsInit = true;
  radioError = false;
  lastScanTime = 0;
  requestUpdate();
}

void BleProximityActivity::onExit() {
  Activity::onExit();
  assert(RenderLock::peek() && "onExit must run under the render lock");
  stopBleScan();
  if (scanInitialized) {
    NimBLEDevice::deinit(true);
    scanInitialized = false;
  }
}

void BleProximityActivity::startBleScan() {
  if (!scanInitialized) return;
  NimBLEScan* scan = NimBLEDevice::getScan();
  scan->setActiveScan(true);
  scan->setInterval(100);
  scan->setWindow(99);
  scan->setMaxResults(MAX_DEVICES);
  scan->setScanCallbacks(&g_scanObserver, true);
  scan->setDuplicateFilter(0);
  scan->clearResults();
  g_scanResultsPending.store(false, std::memory_order_relaxed);
  scanning = true;
  lastScanTime = millis();
  scan->start(0, false, true);
}

void BleProximityActivity::stopBleScan() {
  if (!scanInitialized) return;
  NimBLEDevice::getScan()->stop();
  scanning = false;
}

void BleProximityActivity::collectScanResults() {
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

  std::vector<recon::ble::ProximityDevice> updated = devices;
  updated.reserve(MAX_DEVICES);
  std::for_each(updated.begin(), updated.end(), [](recon::ble::ProximityDevice& device) { device.active = false; });
  for (int i = 0; i < count; i++) {
    const NimBLEAdvertisedDevice* advertised = results.getDevice(i);
    if (!advertised) continue;
    const std::string mac = advertised->getAddress().toString();
    const auto existing = std::find_if(updated.begin(), updated.end(),
                                       [&mac](const recon::ble::ProximityDevice& d) { return d.mac == mac; });
    if (existing != updated.end()) {
      existing->rssi = advertised->getRSSI();
      existing->lastSeen = now;
      existing->active = true;
      if (advertised->haveName() && existing->name == "Unknown") existing->name = advertised->getName();
    } else if (static_cast<int>(updated.size()) < MAX_DEVICES) {
      recon::ble::ProximityDevice device;
      device.name = advertised->haveName() ? advertised->getName() : "Unknown";
      device.mac = mac;
      device.rssi = advertised->getRSSI();
      device.lastSeen = now;
      device.active = true;
      updated.push_back(std::move(device));
    }
  }

  const int restoredIndex = recon::ble::sortAndPruneProximityDevices(updated, now, selectedMac);
  int nextSelectorIndex;
  if (restoredIndex >= 0) {
    nextSelectorIndex = restoredIndex;
  } else {
    nextSelectorIndex = updated.empty() ? 0 : std::min(selectorIndex, static_cast<int>(updated.size()) - 1);
  }
  {
    RenderLock lock;
    devices.swap(updated);
    selectorIndex = nextSelectorIndex;
  }

  lastScanTime = millis();
  scan->start(0, false, true);
  requestUpdate();
}

void BleProximityActivity::loop() {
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

void BleProximityActivity::drawSpinnerView(const char* label) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_BLE_PROXIMITY));
  renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2, label);
}

void BleProximityActivity::render(RenderLock&&) {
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
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_BLE_PROXIMITY));
    renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2, "BLE unavailable");
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  char subtitle[32];
  snprintf(subtitle, sizeof(subtitle), "%zu devices", devices.size());
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_BLE_PROXIMITY),
                 subtitle);
  if (devices.empty()) {
    renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2, "Scanning...");
  } else {
    recon::drawScrollList(
        renderer, contentTop, contentHeight, static_cast<int>(devices.size()), listTop, selectorIndex,
        [this](const int index) { return devices[index].name; },
        [this](const int index) {
          const recon::ble::ProximityDevice& device = devices[index];
          return device.mac + "  " + std::to_string(device.rssi) + "dBm" + (device.active ? "" : " (stale)");
        });
  }
  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), "", "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
