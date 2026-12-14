#include "VendorOuiActivity.h"

#include <EpdFontFamily.h>
#include <HalStorage.h>
#include <I18n.h>

#include <cstdio>
#include <cstring>
#include <string>

#include "MappedInputManager.h"
#include "ProbeFrame.h"
#include "ReconCsv.h"
#include "ReconHelpers.h"
#include "ReconListView.h"
#include "activities/util/KeyboardEntryActivity.h"
#include "components/UITheme.h"
#include "fontIds.h"

namespace {
constexpr uint32_t kBannerMs = 4000;
constexpr std::size_t kMaxMacInput = 17;

std::string localizedVendorForMac(const uint8_t* mac) {
  const std::string_view vendor = recon::vendorForMac(mac);
  if (vendor == "Randomized / private") return tr(STR_VENDOR_RANDOMIZED);
  if (vendor == "Unknown vendor") return tr(STR_VENDOR_UNKNOWN);
  return std::string(vendor);
}
}  // namespace

VendorOuiActivity::~VendorOuiActivity() { recon::stopPromiscuousIfActive(this); }

void VendorOuiActivity::onFrame(const uint8_t* payload, const uint16_t len, const int rssi) {
  recon::ProbeRequest request;
  if (!recon::parseProbeRequest(payload, len, request)) return;

  const bool queued = pending.push([&](ProbeRecord& record) {
    memcpy(record.mac, request.srcMac, sizeof(record.mac));
    memcpy(record.ssid, request.ssid, sizeof(record.ssid));
    record.rssi = static_cast<int8_t>(rssi);
  });
  if (!queued) pendingOverflow.store(true, std::memory_order_relaxed);
}

void VendorOuiActivity::onEnter() {
  Activity::onEnter();
  state = State::Menu;
  scanning = false;
  resultFromScan = false;
  resultsIncomplete = false;
  currentChannel = 1;
  pending.reset();
  pendingOverflow.store(false, std::memory_order_relaxed);
  devices.clear();
  devices.reserve(MAX_DEVICES);
  menuIndex = 0;
  selectorIndex = 0;
  listTop = 0;
  resultMac.clear();
  resultVendor.clear();
  bannerMsg.clear();
  bannerUntilMs = 0;
  requestUpdate();
}

void VendorOuiActivity::startScan() {
  devices.clear();
  pending.reset();
  pendingOverflow.store(false, std::memory_order_relaxed);
  resultsIncomplete = false;
  selectorIndex = 0;
  listTop = 0;
  currentChannel = 1;
  lastHopMs = static_cast<uint32_t>(millis());
  lastUpdateMs = lastHopMs;
  recon::startPromiscuous(this, currentChannel);
  scanning = true;
  state = State::Scan;
  requestUpdate();
}

void VendorOuiActivity::stopScan() {
  if (!scanning) return;
  recon::stopPromiscuous();
  scanning = false;
}

void VendorOuiActivity::onExit() {
  Activity::onExit();
  stopScan();
}

void VendorOuiActivity::drainPending() {
  const int count = pending.drain(pendingBatch);
  if (count == 0) return;

  RenderLock lock;
  for (int i = 0; i < count; i++) addProbe(pendingBatch[i]);
}

void VendorOuiActivity::addProbe(const ProbeRecord& record) {
  for (DeviceEntry& device : devices) {
    if (memcmp(device.mac, record.mac, sizeof(device.mac)) != 0) continue;
    memcpy(device.ssid, record.ssid, sizeof(device.ssid));
    device.rssi = record.rssi;
    return;
  }
  if (devices.size() >= MAX_DEVICES) {
    pendingOverflow.store(true, std::memory_order_relaxed);
    return;
  }

  DeviceEntry device{};
  memcpy(device.mac, record.mac, sizeof(device.mac));
  memcpy(device.ssid, record.ssid, sizeof(device.ssid));
  device.rssi = record.rssi;
  devices.push_back(std::move(device));
}

void VendorOuiActivity::openManualEntry() {
  startActivityForResult(
      std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, tr(STR_VENDOR_ENTER_MAC), "", kMaxMacInput),
      [this](const ActivityResult& result) {
        if (result.isCancelled) return;
        const std::string text = std::get<KeyboardResult>(result.data).text;
        uint8_t mac[6]{};
        if (!parseMac(text.c_str(), mac)) {
          resultMac = text;
          resultVendor = tr(STR_VENDOR_INVALID_MAC);
        } else {
          char formatted[18];
          recon::macToString(mac, formatted, sizeof(formatted));
          resultMac = formatted;
          resultVendor = localizedVendorForMac(mac);
        }
        resultFromScan = false;
        state = State::Result;
        requestUpdate();
      });
}

void VendorOuiActivity::showResult(const uint8_t* mac, const bool fromScan) {
  char formatted[18];
  recon::macToString(mac, formatted, sizeof(formatted));
  resultMac = formatted;
  resultVendor = localizedVendorForMac(mac);
  resultFromScan = fromScan;
  state = State::Result;
  requestUpdate();
}

bool VendorOuiActivity::parseMac(const char* text, uint8_t* mac) {
  char digits[13];
  std::size_t count = 0;
  char separator = 0;
  for (std::size_t i = 0; text[i] != '\0'; i++) {
    const char c = text[i];
    if (c == ':' || c == '-') {
      if (separator != 0 && separator != c) return false;
      separator = c;
      continue;
    }
    if (count == 12 || !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))) {
      return false;
    }
    digits[count++] = c;
  }
  if (count != 12) return false;
  if (separator != 0) {
    if (strlen(text) != 17) return false;
    for (std::size_t i = 0; i < 17; i++) {
      if ((i % 3 == 2) != (text[i] == separator)) return false;
    }
  }

  for (std::size_t i = 0; i < 6; i++) {
    unsigned int byte = 0;
    const char pair[] = {digits[i * 2], digits[i * 2 + 1], '\0'};
    if (sscanf(pair, "%2x", &byte) != 1) return false;
    mac[i] = static_cast<uint8_t>(byte);
  }
  return true;
}

void VendorOuiActivity::saveToCsv() {
  std::vector<DeviceEntry> snapshot;
  {
    RenderLock lock;
    snapshot = devices;
  }
  Storage.mkdir("/recon", true);
  char filename[48];
  snprintf(filename, sizeof(filename), "/recon/vendor_oui_%lu.csv", millis());

  String csv;
  csv.reserve(48 + snapshot.size() * 80);
  csv += recon::csvField(tr(STR_VENDOR_CSV_MAC)).c_str();
  csv += ",";
  csv += recon::csvField(tr(STR_VENDOR_CSV_NAME)).c_str();
  csv += ",";
  csv += recon::csvField(tr(STR_VENDOR_CSV_SSID)).c_str();
  csv += ",";
  csv += recon::csvField(tr(STR_VENDOR_CSV_RSSI)).c_str();
  csv += "\n";
  for (const DeviceEntry& device : snapshot) {
    char mac[18];
    recon::macToString(device.mac, mac, sizeof(mac));
    csv += recon::csvField(mac).c_str();
    csv += ",";
    csv += recon::csvField(localizedVendorForMac(device.mac)).c_str();
    csv += ",";
    csv += recon::csvField(std::string(device.ssid)).c_str();
    csv += ",";
    csv += String(static_cast<int>(device.rssi));
    csv += "\n";
  }
  bannerMsg = Storage.writeFile(filename, csv) ? tr(STR_VENDOR_CSV_SAVED) : tr(STR_VENDOR_CSV_FAILED);
  bannerUntilMs = static_cast<uint32_t>(millis()) + kBannerMs;
  requestUpdate();
}

void VendorOuiActivity::loop() {
  if (state == State::Menu) {
    buttonNavigator.onNext([this] {
      menuIndex = ButtonNavigator::nextIndex(menuIndex, 2);
      requestUpdate();
    });
    buttonNavigator.onPrevious([this] {
      menuIndex = ButtonNavigator::previousIndex(menuIndex, 2);
      requestUpdate();
    });
    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
      if (menuIndex == 0)
        openManualEntry();
      else
        startScan();
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
    return;
  }

  if (state == State::Result) {
    if (resultFromScan) {
      const uint32_t nowMs = static_cast<uint32_t>(millis());
      drainPending();
      if (pendingOverflow.exchange(false, std::memory_order_relaxed)) resultsIncomplete = true;
      if (nowMs - lastHopMs >= HOP_INTERVAL_MS) {
        lastHopMs = nowMs;
        recon::hopToNextChannel(currentChannel);
      }
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      state = resultFromScan ? State::Scan : State::Menu;
      requestUpdate();
    }
    return;
  }

  const uint32_t nowMs = static_cast<uint32_t>(millis());
  drainPending();
  const bool dropped = pendingOverflow.exchange(false, std::memory_order_relaxed);
  if (dropped) resultsIncomplete = true;
  if (nowMs - lastHopMs >= HOP_INTERVAL_MS) {
    lastHopMs = nowMs;
    recon::hopToNextChannel(currentChannel);
  }
  if (nowMs - lastUpdateMs >= UPDATE_INTERVAL_MS || dropped) {
    lastUpdateMs = nowMs;
    requestUpdate();
  }

  const int count = static_cast<int>(devices.size());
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
    if (mappedInput.getHeldTime() >= 500)
      saveToCsv();
    else if (!devices.empty())
      showResult(devices[selectorIndex].mac, true);
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
    stopScan();
    state = State::Menu;
    requestUpdate();
  }
}

void VendorOuiActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  renderer.clearScreen();

  if (state == State::Menu) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_VENDOR_OUI));
    const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
    const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), tr(STR_SELECT), "^", "v");
    recon::drawScrollList(
        renderer, contentTop, contentHeight, 2, listTop, menuIndex,
        [](const int i) { return std::string(i == 0 ? tr(STR_VENDOR_MANUAL) : tr(STR_VENDOR_SCAN)); },
        [](const int i) { return std::string(i == 0 ? tr(STR_VENDOR_ENTER_MAC) : tr(STR_VENDOR_SCAN_HINT)); });
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == State::Result) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_VENDOR_OUI));
    int y = metrics.topPadding + metrics.headerHeight + 40;
    renderer.drawCenteredText(SMALL_FONT_ID, y, tr(STR_VENDOR_MAC));
    y += 25;
    renderer.drawCenteredText(UI_10_FONT_ID, y, resultMac.c_str(), true, EpdFontFamily::BOLD);
    y += 50;
    renderer.drawCenteredText(SMALL_FONT_ID, y, tr(STR_VENDOR_MANUFACTURER));
    y += 25;
    renderer.drawCenteredText(UI_12_FONT_ID, y, resultVendor.c_str(), true, EpdFontFamily::BOLD);
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  const uint32_t nowMs = static_cast<uint32_t>(millis());
  const bool showBanner = !bannerMsg.empty() && nowMs < bannerUntilMs;
  const std::string subtitle =
      showBanner ? bannerMsg : (resultsIncomplete ? tr(STR_VENDOR_INCOMPLETE) : tr(STR_VENDOR_SCAN_HINT));
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_VENDOR_OUI),
                 subtitle.c_str());
  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;
  if (devices.empty()) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, tr(STR_VENDOR_WAITING));
  } else {
    recon::drawScrollList(
        renderer, contentTop, contentHeight, static_cast<int>(devices.size()), listTop, selectorIndex,
        [this](const int i) {
          return devices[i].ssid[0] == '\0' ? std::string(tr(STR_VENDOR_BROADCAST)) : std::string(devices[i].ssid);
        },
        [this](const int i) {
          char line[72];
          char mac[18];
          recon::macToString(devices[i].mac, mac, sizeof(mac));
          const std::string vendor = localizedVendorForMac(devices[i].mac);
          snprintf(line, sizeof(line), "%s  %s", mac, vendor.c_str());
          return std::string(line);
        });
  }
  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_VENDOR_LOOKUP), "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, tr(STR_VENDOR_HOLD_CSV), labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
