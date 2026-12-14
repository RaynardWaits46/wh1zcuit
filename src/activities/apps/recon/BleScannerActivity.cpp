#include "BleScannerActivity.h"

#include <BlePageTurner.h>
#include <EpdFontFamily.h>
#include <HalStorage.h>
#include <I18n.h>
#include <NimBLEDevice.h>

#include <algorithm>
#include <atomic>
#include <cassert>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#include "BleFormat.h"
#include "MappedInputManager.h"
#include "ReconCsv.h"
#include "ReconListView.h"
#include "activities/RenderLock.h"
#include "components/UITheme.h"
#include "fontIds.h"

namespace {
constexpr int kMaxServices = 20;
constexpr int kMaxCharacteristics = 30;
constexpr uint32_t kConnectTimeoutMs = 5000;
constexpr unsigned long kFirstPaintMs = 1000;  // floor before the first result harvest
constexpr unsigned long kBannerMs = 4000;      // how long a scan-view status banner stays up

// Set on the NimBLE host task when an advertisement arrives; read on the main
// loop to decide when to harvest results. NimBLEScan::getResults() copies the
// internal result vector, which crashes if read while the host task is still
// mutating it, so the loop never calls getResults() until it has stopped the
// scan. Only one scanner activity runs at a time, so a single flag suffices.
std::atomic<bool> g_scanResultsPending{false};

class ScanObserver : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice*) override { g_scanResultsPending.store(true, std::memory_order_relaxed); }
};
ScanObserver g_scanObserver;
}  // namespace

using recon::csvField;
using recon::ble::bytesToAsciiSafe;
using recon::ble::bytesToHex;
using recon::ble::propertiesToString;
using recon::ble::resolveCharName;
using recon::ble::resolveServiceName;
using recon::ble::shortCode;

// ---- radio handoff ----

// The BLE page turner owns NimBLE (BleKeyboardHost). We declare
// requiresExclusiveRadio(), and the host yields the module for us (main loop);
// here we only observe that it has fully let go before taking the radio, so
// the single NimBLE connection slot is never claimed twice.
bool BleScannerActivity::radioReleased() const {
  const bleturner::Status st = bleturner::status();
  if (!st.compiledIn) return true;
  return !st.running && !st.starting && !st.stopping && !st.connecting;
}

// ---- lifecycle ----

void BleScannerActivity::onEnter() {
  Activity::onEnter();
  state = SCANNING_VIEW;
  devices.clear();
  services.clear();
  characteristics.clear();
  selectorIndex = 0;
  listTop = 0;
  selectedDevice = -1;
  selectedService = -1;
  selectedChar = -1;
  scanning = false;
  scanInitialized = false;
  connected = false;
  radioError = false;
  bannerMsg.clear();
  bannerUntil = 0;
  client = nullptr;
  needsInit = true;
  requestUpdate();
}

void BleScannerActivity::onExit() {
  Activity::onExit();
  // The framework runs onExit() under the render lock (ActivityManager drops it
  // only before onEnter), so the render task is quiescent here: tearing down the
  // client and radio touches no vector a repaint could be reading.
  assert(RenderLock::peek() && "onExit must run under the render lock");
  disconnect();
  stopBleScan();
  if (scanInitialized) {
    NimBLEDevice::deinit(true);
    scanInitialized = false;
  }
}

// ---- scan ----

void BleScannerActivity::startBleScan() {
  if (!scanInitialized) return;
  NimBLEScan* scan = NimBLEDevice::getScan();
  scan->setActiveScan(true);
  scan->setInterval(100);
  scan->setWindow(99);
  scan->setMaxResults(MAX_DEVICES);
  // Duplicates reported (filter off) keeps RSSI live. setScanCallbacks also sets
  // the duplicate filter from its wantDuplicates arg, so pass true and set the
  // filter explicitly AFTER it, not before where it would be overridden.
  scan->setScanCallbacks(&g_scanObserver, true);
  scan->setDuplicateFilter(0);
  scan->clearResults();
  g_scanResultsPending.store(false, std::memory_order_relaxed);
  scanning = true;
  lastScanTime = millis();
  scan->start(0, false, true);  // forever, non-blocking
}

void BleScannerActivity::stopBleScan() {
  if (!scanInitialized) return;
  NimBLEDevice::getScan()->stop();
  scanning = false;
}

void BleScannerActivity::collectScanResults() {
  // Harvest after a short delay for the first batch (fast first paint once the
  // callback flags an advert), then at a fixed calm cadence no matter how fast
  // adverts arrive, so scan stop/start and e-ink repaints stay bounded. Decided
  // without touching the result set, which is unsafe to read while scanning.
  const unsigned long sinceLast = millis() - lastScanTime;
  const bool firstBatch = devices.empty() && g_scanResultsPending.load(std::memory_order_relaxed);
  if (sinceLast < (firstBatch ? kFirstPaintMs : SCAN_REFRESH_MS)) return;

  // Stop first so the host task is no longer mutating the results, then build
  // the next list in a scratch copy: the only write to the render-shared
  // `devices` vector is a swap under the render lock, because loop() runs
  // without that lock (render runs on its own task).
  NimBLEScan* scan = NimBLEDevice::getScan();
  scan->stop();
  g_scanResultsPending.store(false, std::memory_order_relaxed);
  const NimBLEScanResults results = scan->getResults();
  const int count = results.getCount();

  // Keep a stable first-seen display order: existing devices are updated in
  // place and new ones appended, so rows never reorder under the cursor while
  // scrolling. selectedMac is restored below only as a safety net.
  std::string selectedMac;
  if (selectorIndex >= 0 && selectorIndex < static_cast<int>(devices.size())) selectedMac = devices[selectorIndex].mac;

  std::vector<BleDevice> updated = devices;
  updated.reserve(MAX_DEVICES);
  for (int i = 0; i < count; i++) {
    const NimBLEAdvertisedDevice* dev = results.getDevice(i);
    if (!dev) continue;
    std::string mac = dev->getAddress().toString();
    auto it = std::find_if(updated.begin(), updated.end(), [&mac](const BleDevice& d) { return d.mac == mac; });
    if (it != updated.end()) {
      it->rssi = dev->getRSSI();
      if (dev->haveName() && it->name == "Unknown") it->name = dev->getName();
    } else if (static_cast<int>(updated.size()) < MAX_DEVICES) {
      BleDevice newDev;
      newDev.name = dev->haveName() ? dev->getName() : "Unknown";
      newDev.mac = mac;
      newDev.rssi = dev->getRSSI();
      newDev.address = dev->getAddress();
      updated.push_back(std::move(newDev));
    }
  }

  if (!selectedMac.empty()) {
    auto sel = std::find_if(updated.begin(), updated.end(),
                            [&selectedMac](const BleDevice& d) { return d.mac == selectedMac; });
    if (sel != updated.end()) selectorIndex = static_cast<int>(sel - updated.begin());
  }

  {
    RenderLock lock;
    devices.swap(updated);
  }
  lastScanTime = millis();
  scan->start(0, false, true);  // restart drops stale results and re-arms the scan
  requestUpdate();
}

void BleScannerActivity::saveToCsv() {
  Storage.mkdir("/recon", true);  // best effort; writeFile is the real success signal
  char filename[48];
  snprintf(filename, sizeof(filename), "/recon/ble_scan_%lu.csv", millis());

  String csv = "Name,MAC,RSSI\n";
  for (const auto& dev : devices) {
    csv += String(csvField(dev.name).c_str()) + "," + csvField(dev.mac).c_str() + "," + String(dev.rssi) + "\n";
  }
  bannerMsg = Storage.writeFile(filename, csv) ? "Saved to /recon" : "CSV save failed";
  bannerUntil = millis() + kBannerMs;
  requestUpdate();
}

// ---- connection ----

void BleScannerActivity::connectToDevice(int index) {
  if (index < 0 || index >= static_cast<int>(devices.size())) return;
  selectedDevice = index;
  bannerMsg.clear();
  state = CONNECTING;
  requestUpdate(true);  // paint the spinner before the blocking connect

  stopBleScan();  // free the radio before connecting: scan and connect contend
  client = NimBLEDevice::createClient();
  if (client) client->setConnectTimeout(kConnectTimeoutMs);
  connected = client && client->connect(devices[index].address);

  if (connected) {
    enumerateServices();
    state = SERVICES;
    selectorIndex = 0;
    listTop = 0;
  } else {
    if (client) {
      NimBLEDevice::deleteClient(client);
      client = nullptr;
    }
    bannerMsg = "Connect failed";
    bannerUntil = millis() + kBannerMs;
    state = SCANNING_VIEW;
    startBleScan();
  }
  requestUpdate();
}

// No render lock and no vector clears: onExit() runs this while the framework
// already holds the (non-recursive) render lock, and the scanning view never
// reads services/characteristics, so stale entries are simply overwritten by
// the next connect's locked swap.
void BleScannerActivity::disconnect() {
  if (client) {
    if (connected) client->disconnect();
    NimBLEDevice::deleteClient(client);
    client = nullptr;
  }
  connected = false;
}

void BleScannerActivity::enumerateServices() {
  if (!client || !connected) {
    RenderLock lock;
    services.clear();
    return;
  }

  // GATT discovery blocks, so build off-screen and publish with one locked swap.
  std::vector<ServiceInfo> built;
  built.reserve(kMaxServices);
  for (NimBLERemoteService* svc : client->getServices(true)) {
    if (static_cast<int>(built.size()) >= kMaxServices) break;
    ServiceInfo info;
    info.uuid = svc->getUUID().toString();
    const char* resolved = resolveServiceName(info.uuid);
    info.name = resolved ? resolved : shortCode(info.uuid);
    if (info.name.empty()) info.name = info.uuid;
    info.charCount = static_cast<int>(svc->getCharacteristics(true).size());
    built.push_back(std::move(info));
  }

  RenderLock lock;
  services.swap(built);
}

void BleScannerActivity::enumerateCharacteristics(int serviceIndex) {
  if (!client || !connected || serviceIndex < 0 || serviceIndex >= static_cast<int>(services.size())) {
    RenderLock lock;
    characteristics.clear();
    return;
  }

  const auto& svcs = client->getServices();
  if (serviceIndex >= static_cast<int>(svcs.size())) {
    RenderLock lock;
    characteristics.clear();
    return;
  }

  std::vector<CharInfo> built;
  built.reserve(kMaxCharacteristics);
  for (NimBLERemoteCharacteristic* ch : svcs[serviceIndex]->getCharacteristics()) {
    if (static_cast<int>(built.size()) >= kMaxCharacteristics) break;
    CharInfo info;
    info.uuid = ch->getUUID().toString();
    const char* resolved = resolveCharName(info.uuid);
    info.name = resolved ? resolved : info.uuid;
    info.canRead = ch->canRead();
    info.canWrite = ch->canWrite() || ch->canWriteNoResponse();
    info.canNotify = ch->canNotify();
    info.properties = 0;
    if (info.canRead) info.properties |= 0x02;
    if (info.canWrite) info.properties |= 0x08;
    if (info.canNotify) info.properties |= 0x10;
    info.value = info.canRead ? "(press OK to read)" : "(not readable)";
    built.push_back(std::move(info));
  }

  RenderLock lock;
  characteristics.swap(built);
}

void BleScannerActivity::readCharacteristic(int charIndex) {
  if (!client || !connected || selectedService < 0) return;
  if (charIndex < 0 || charIndex >= static_cast<int>(characteristics.size())) return;

  const auto& svcs = client->getServices();
  if (selectedService >= static_cast<int>(svcs.size())) return;
  const auto& chars = svcs[selectedService]->getCharacteristics();
  if (charIndex >= static_cast<int>(chars.size())) return;

  NimBLERemoteCharacteristic* ch = chars[charIndex];
  if (!ch->canRead()) return;

  const NimBLEAttValue val = ch->readValue();  // blocking read of this one characteristic
  std::string formatted;
  if (val.length() == 0) {
    formatted = "(empty)";
  } else {
    formatted = bytesToHex(val.data(), val.length());
    const std::string ascii = bytesToAsciiSafe(val.data(), val.length());
    if (!ascii.empty()) formatted += " (" + ascii + ")";
  }

  RenderLock lock;
  characteristics[charIndex].value = std::move(formatted);
}

// ---- input ----

void BleScannerActivity::setListIndex(int index, int count) {
  if (count <= 0) return;
  selectorIndex = index;
  bannerMsg.clear();  // clear the transient banner once the user moves on
  bannerUntil = 0;
  requestUpdate();
}

void BleScannerActivity::loop() {
  if (needsInit) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      finish();
      return;
    }
    if (!radioReleased()) return;  // page turner still stopping; stay on the spinner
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

  if (state == CONNECTING) return;  // connectToDevice is synchronous

  if (state == SERVICES) {
    const int svcCount = static_cast<int>(services.size());
    buttonNavigator.onNext(
        [this, svcCount] { setListIndex(ButtonNavigator::nextIndex(selectorIndex, svcCount), svcCount); });
    buttonNavigator.onPrevious(
        [this, svcCount] { setListIndex(ButtonNavigator::previousIndex(selectorIndex, svcCount), svcCount); });

    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm) && !services.empty()) {
      selectedService = selectorIndex;
      enumerateCharacteristics(selectorIndex);
      state = CHARACTERISTICS;
      selectorIndex = 0;
      listTop = 0;
      requestUpdate();
      return;
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      disconnect();
      state = SCANNING_VIEW;
      selectorIndex = selectedDevice >= 0 ? selectedDevice : 0;
      listTop = 0;
      startBleScan();
      requestUpdate();
    }
    return;
  }

  if (state == CHARACTERISTICS) {
    const int charCount = static_cast<int>(characteristics.size());
    buttonNavigator.onNext(
        [this, charCount] { setListIndex(ButtonNavigator::nextIndex(selectorIndex, charCount), charCount); });
    buttonNavigator.onPrevious(
        [this, charCount] { setListIndex(ButtonNavigator::previousIndex(selectorIndex, charCount), charCount); });

    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm) && !characteristics.empty()) {
      selectedChar = selectorIndex;
      if (characteristics[selectorIndex].canRead) readCharacteristic(selectorIndex);
      state = CHAR_VALUE;
      requestUpdate();
      return;
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      state = SERVICES;
      selectorIndex = selectedService >= 0 ? selectedService : 0;
      listTop = 0;
      requestUpdate();
    }
    return;
  }

  if (state == CHAR_VALUE) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
      if (selectedChar >= 0 && selectedChar < static_cast<int>(characteristics.size())) {
        readCharacteristic(selectedChar);
        requestUpdate();
      }
      return;
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      state = CHARACTERISTICS;
      selectorIndex = selectedChar >= 0 ? selectedChar : 0;
      requestUpdate();
    }
    return;
  }

  // SCANNING_VIEW
  if (scanning && scanInitialized) collectScanResults();

  const int count = static_cast<int>(devices.size());
  buttonNavigator.onNext([this, count] { setListIndex(ButtonNavigator::nextIndex(selectorIndex, count), count); });
  buttonNavigator.onPrevious(
      [this, count] { setListIndex(ButtonNavigator::previousIndex(selectorIndex, count), count); });

  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    if (mappedInput.getHeldTime() >= CSV_HOLD_MS) {
      saveToCsv();
    } else if (!devices.empty()) {
      connectToDevice(selectorIndex);
    }
    requestUpdate();
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
}

// ---- render ----

void BleScannerActivity::drawSpinnerView(const char* label) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_BLE_SCANNER));
  renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2, label);
}

void BleScannerActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;
  const int leftPad = metrics.contentSidePadding;

  renderer.clearScreen();

  if (needsInit) {
    drawSpinnerView("Starting BLE...");
    renderer.displayBuffer();
    return;
  }

  if (radioError) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_BLE_SCANNER));
    renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2, "BLE unavailable");
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == CONNECTING) {
    drawSpinnerView("Connecting...");
    renderer.displayBuffer();
    return;
  }

  if (state == SERVICES) {
    const char* devName = (selectedDevice >= 0 && selectedDevice < static_cast<int>(devices.size()))
                              ? devices[selectedDevice].name.c_str()
                              : "Device";
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, devName, "Services");
    if (!services.empty()) {
      recon::drawScrollList(
          renderer, contentTop, contentHeight, static_cast<int>(services.size()), listTop, selectorIndex,
          [this](int i) { return services[i].name; },
          [this](int i) {
            char buf[24];
            snprintf(buf, sizeof(buf), "%d characteristics", services[i].charCount);
            return std::string(buf);
          });
    } else {
      renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, "No services found");
    }
    const auto labels = mappedInput.mapLabels("Discon.", "Explore", "^", "v");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == CHARACTERISTICS) {
    const char* svcName = (selectedService >= 0 && selectedService < static_cast<int>(services.size()))
                              ? services[selectedService].name.c_str()
                              : "Service";
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, svcName, "Characteristics");
    if (!characteristics.empty()) {
      recon::drawScrollList(
          renderer, contentTop, contentHeight, static_cast<int>(characteristics.size()), listTop, selectorIndex,
          [this](int i) {
            return characteristics[i].name + " [" + propertiesToString(characteristics[i].properties) + "]";
          },
          [this](int i) {
            const std::string& val = characteristics[i].value;
            return val.size() > 40 ? val.substr(0, 37) + "..." : val;
          });
    } else {
      renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, "No characteristics");
    }
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Read", "^", "v");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == CHAR_VALUE) {
    const char* charName = (selectedChar >= 0 && selectedChar < static_cast<int>(characteristics.size()))
                               ? characteristics[selectedChar].name.c_str()
                               : "Characteristic";
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, charName);
    int y = contentTop + 10;
    constexpr int lineH = 45;
    if (selectedChar >= 0 && selectedChar < static_cast<int>(characteristics.size())) {
      const CharInfo& ch = characteristics[selectedChar];
      renderer.drawText(SMALL_FONT_ID, leftPad, y, "UUID", true, EpdFontFamily::BOLD);
      renderer.drawText(UI_10_FONT_ID, leftPad, y + 22, ch.uuid.c_str());
      y += lineH;
      renderer.drawText(SMALL_FONT_ID, leftPad, y, "Properties", true, EpdFontFamily::BOLD);
      std::string props = propertiesToString(ch.properties);
      if (ch.canRead) props += "  Read";
      if (ch.canWrite) props += "  Write";
      if (ch.canNotify) props += "  Notify";
      renderer.drawText(UI_10_FONT_ID, leftPad, y + 22, props.c_str());
      y += lineH;
      std::string hexPart = ch.value;
      const auto parenPos = ch.value.find(" (");
      if (parenPos != std::string::npos) hexPart = ch.value.substr(0, parenPos);
      renderer.drawText(SMALL_FONT_ID, leftPad, y, "Value (hex)", true, EpdFontFamily::BOLD);
      renderer.drawText(UI_10_FONT_ID, leftPad, y + 22, hexPart.c_str());
      y += lineH;
      if (parenPos != std::string::npos && ch.value.size() > parenPos + 2) {
        std::string asciiPart = ch.value.substr(parenPos + 2);
        if (!asciiPart.empty() && asciiPart.back() == ')') asciiPart.pop_back();
        renderer.drawText(SMALL_FONT_ID, leftPad, y, "Value (ASCII)", true, EpdFontFamily::BOLD);
        renderer.drawText(UI_10_FONT_ID, leftPad, y + 22, asciiPart.c_str());
      }
    }
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Re-read", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  // SCANNING_VIEW
  const bool showBanner = !bannerMsg.empty() && millis() < bannerUntil;
  const std::string subtitle = showBanner ? bannerMsg : (std::to_string(devices.size()) + " devices");
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_BLE_SCANNER),
                 subtitle.c_str());
  if (devices.empty()) {
    renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2, "Scanning...");
  } else {
    // Reserve a line below the list for the tap/hold hint.
    const int hintH = renderer.getLineHeight(SMALL_FONT_ID);
    recon::drawScrollList(
        renderer, contentTop, contentHeight - hintH - 4, static_cast<int>(devices.size()), listTop, selectorIndex,
        [this](int i) { return devices[i].name; },
        [this](int i) { return devices[i].mac + "  " + std::to_string(devices[i].rssi) + "dBm"; });
    renderer.drawCenteredText(SMALL_FONT_ID, contentTop + contentHeight - hintH, "Select: connect    Hold: save CSV");
  }
  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_CONNECT), "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
