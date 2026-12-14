#include "PhoneTetherActivity.h"

#include <BlePageTurner.h>
#include <EpdFontFamily.h>
#include <HalStorage.h>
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
constexpr const char* kTargetDir = "/recon";
constexpr const char* kTargetPath = "/recon/tether.cfg";

// Set on the NimBLE host task when an advert arrives; read on the main loop only
// as a liveness hint. getResults() is read after the scan is stopped.
std::atomic<bool> g_tetherResultsPending{false};

class TetherScanObserver : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice*) override {
    g_tetherResultsPending.store(true, std::memory_order_relaxed);
  }
};
TetherScanObserver g_tetherObserver;

float rssiToFraction(int rssi) {
  constexpr int kMin = -100;
  constexpr int kMax = -40;
  if (rssi <= kMin) return 0.0f;
  if (rssi >= kMax) return 1.0f;
  return static_cast<float>(rssi - kMin) / static_cast<float>(kMax - kMin);
}

std::string trimCr(std::string s) {
  if (!s.empty() && s.back() == '\r') s.pop_back();
  return s;
}
}  // namespace

// ---- radio handoff ----

bool PhoneTetherActivity::radioReleased() const {
  const bleturner::Status status = bleturner::status();
  if (!status.compiledIn) return true;
  return !status.running && !status.starting && !status.stopping && !status.connecting;
}

// ---- persistence ----

void PhoneTetherActivity::loadTarget() {
  targetMac.clear();
  targetName.clear();
  std::string contents;
  if (!Storage.exists(kTargetPath)) return;
  if (!Storage.readFileToString("TETHER", kTargetPath, 128, contents)) return;

  const auto nl = contents.find('\n');
  const std::string macLine = trimCr(nl == std::string::npos ? contents : contents.substr(0, nl));
  if (!recon::tether::isValidMacString(macLine)) return;
  targetMac = macLine;
  if (nl != std::string::npos) {
    const std::string rest = contents.substr(nl + 1);
    const auto nl2 = rest.find('\n');
    targetName = trimCr(nl2 == std::string::npos ? rest : rest.substr(0, nl2));
  }
}

void PhoneTetherActivity::saveTarget() {
  Storage.mkdir(kTargetDir, true);
  String contents = String(targetMac.c_str()) + "\n" + String(targetName.c_str()) + "\n";
  Storage.writeFile(kTargetPath, contents);
}

// ---- lifecycle ----

void PhoneTetherActivity::onEnter() {
  Activity::onEnter();
  devices.clear();
  selectorIndex = 0;
  listTop = 0;
  currentRssi = -127;
  targetSeen = false;
  lastSeenTime = 0;
  scanning = false;
  scanInitialized = false;
  radioError = false;
  loadTarget();
  state = recon::tether::isValidMacString(targetMac) ? MONITORING : SELECT;
  needsInit = true;
  requestUpdate();
}

void PhoneTetherActivity::onExit() {
  Activity::onExit();
  assert(RenderLock::peek() && "onExit must run under the render lock");
  stopBleScan();
  if (scanInitialized) {
    NimBLEDevice::deinit(true);
    scanInitialized = false;
  }
}

// ---- scan ----

void PhoneTetherActivity::startBleScan() {
  if (!scanInitialized) return;
  NimBLEScan* scan = NimBLEDevice::getScan();
  scan->setActiveScan(true);
  scan->setInterval(100);
  scan->setWindow(99);
  scan->setMaxResults(MAX_DEVICES);
  scan->setScanCallbacks(&g_tetherObserver, true);
  scan->setDuplicateFilter(0);
  scan->clearResults();
  g_tetherResultsPending.store(false, std::memory_order_relaxed);
  scanning = true;
  lastScanTime = millis();
  scan->start(0, false, true);  // forever, non-blocking
}

void PhoneTetherActivity::stopBleScan() {
  if (!scanInitialized) return;
  NimBLEDevice::getScan()->stop();
  scanning = false;
}

void PhoneTetherActivity::collectSelectResults() {
  if (millis() - lastScanTime < SELECT_REFRESH_MS) return;
  NimBLEScan* scan = NimBLEDevice::getScan();
  scan->stop();
  const NimBLEScanResults results = scan->getResults();
  const int count = results.getCount();

  std::vector<Device> found;
  found.reserve(count);
  for (int i = 0; i < count && static_cast<int>(found.size()) < MAX_DEVICES; i++) {
    const NimBLEAdvertisedDevice* adv = results.getDevice(i);
    if (!adv) continue;
    found.push_back(Device{adv->getAddress().toString(), adv->getName(), adv->getRSSI()});
  }
  std::sort(found.begin(), found.end(), [](const Device& a, const Device& b) { return a.rssi > b.rssi; });

  std::string selectedMac;
  if (selectorIndex >= 0 && selectorIndex < static_cast<int>(devices.size())) selectedMac = devices[selectorIndex].mac;
  int nextSelector = 0;
  if (!selectedMac.empty()) {
    const auto it =
        std::find_if(found.begin(), found.end(), [&selectedMac](const Device& d) { return d.mac == selectedMac; });
    if (it != found.end()) nextSelector = static_cast<int>(it - found.begin());
  }

  {
    RenderLock lock;
    devices.swap(found);
    selectorIndex = devices.empty() ? 0 : std::min(nextSelector, static_cast<int>(devices.size()) - 1);
  }
  scan->clearResults();
  lastScanTime = millis();
  scan->start(0, false, true);
  requestUpdate();
}

void PhoneTetherActivity::collectMonitorResults() {
  if (millis() - lastScanTime < MONITOR_REFRESH_MS) return;
  NimBLEScan* scan = NimBLEDevice::getScan();
  scan->stop();
  const NimBLEScanResults results = scan->getResults();
  const int count = results.getCount();
  const unsigned long now = millis();

  for (int i = 0; i < count; i++) {
    const NimBLEAdvertisedDevice* adv = results.getDevice(i);
    if (!adv) continue;
    if (!recon::tether::macMatches(adv->getAddress().toString(), targetMac)) continue;
    RenderLock lock;
    currentRssi = adv->getRSSI();
    targetSeen = true;
    lastSeenTime = now;
    if (adv->haveName()) targetName = adv->getName();
    break;
  }

  scan->clearResults();
  lastScanTime = now;
  scan->start(0, false, true);
  requestUpdate();
}

void PhoneTetherActivity::beginMonitoring() {
  targetSeen = false;
  currentRssi = -127;
  lastSeenTime = 0;  // only arm the lost timer after the first sighting
  lastScanTime = 0;  // force an immediate collect
  state = MONITORING;
  requestUpdate();
}

// ---- loop ----

void PhoneTetherActivity::loop() {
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

  const bool swap = mappedInput.isNavDirectionSwapped();
  const auto scrollNext = swap ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
  const auto scrollPrev = swap ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
  const auto scrollNextAlt = swap ? MappedInputManager::Button::Left : MappedInputManager::Button::Right;
  const auto scrollPrevAlt = swap ? MappedInputManager::Button::Right : MappedInputManager::Button::Left;

  if (state == SELECT) {
    if (scanInitialized) collectSelectResults();

    const int count = static_cast<int>(devices.size());
    if (count > 0 && (mappedInput.wasReleased(scrollNext) || mappedInput.wasReleased(scrollNextAlt))) {
      selectorIndex = ButtonNavigator::nextIndex(selectorIndex, count);
      requestUpdate();
    }
    if (count > 0 && (mappedInput.wasReleased(scrollPrev) || mappedInput.wasReleased(scrollPrevAlt))) {
      selectorIndex = ButtonNavigator::previousIndex(selectorIndex, count);
      requestUpdate();
    }
    if (count > 0 && mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
      targetMac = devices[selectorIndex].mac;
      targetName = devices[selectorIndex].name;
      saveTarget();
      beginMonitoring();
      return;
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
    return;
  }

  if (state == MONITORING) {
    if (scanInitialized) collectMonitorResults();
    if (recon::tether::phoneLost(lastSeenTime, millis(), LOST_TIMEOUT_MS)) {
      state = ALERT;
      requestUpdate();
      return;
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {  // re-pick
      {
        RenderLock lock;
        devices.clear();
        selectorIndex = 0;
        listTop = 0;
      }
      lastScanTime = 0;
      state = SELECT;
      requestUpdate();
      return;
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
    return;
  }

  // ALERT: keep scanning so the reading is fresh on resume. Back exits; any other
  // key acknowledges the alert and arms a fresh lost window.
  if (scanInitialized) collectMonitorResults();
  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
    finish();
    return;
  }
  const bool resumeKey = mappedInput.wasReleased(MappedInputManager::Button::Confirm) ||
                         mappedInput.wasReleased(MappedInputManager::Button::Up) ||
                         mappedInput.wasReleased(MappedInputManager::Button::Down) ||
                         mappedInput.wasReleased(MappedInputManager::Button::Left) ||
                         mappedInput.wasReleased(MappedInputManager::Button::Right);
  if (resumeKey) {
    lastSeenTime = millis();  // give it another full window before re-alerting
    state = MONITORING;
    requestUpdate();
  }
}

// ---- render ----

void PhoneTetherActivity::drawSpinnerView(const char* label) const {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "BLE Leash");
  renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2, label);
  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}

void PhoneTetherActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const Rect headerRect{0, metrics.topPadding, pageWidth, metrics.headerHeight};

  renderer.clearScreen();

  if (needsInit) {
    drawSpinnerView("Starting BLE...");
    renderer.displayBuffer();
    return;
  }
  if (radioError) {
    GUI.drawHeader(renderer, headerRect, "BLE Leash");
    renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2, "BLE unavailable");
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;

  if (state == SELECT) {
    char subtitle[48];
    snprintf(subtitle, sizeof(subtitle), "Hold device close, pick Near  (%d)", static_cast<int>(devices.size()));
    GUI.drawHeader(renderer, headerRect, "BLE Leash", subtitle);
    if (devices.empty()) {
      renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2, "Scanning...");
    } else {
      // Phones rarely advertise a name and randomize their MAC, so lead each row
      // with proximity: hold the phone to the device and the strong "Near" row at
      // the top (list is sorted by RSSI) is almost certainly it.
      recon::drawScrollList(
          renderer, contentTop, contentHeight, static_cast<int>(devices.size()), listTop, selectorIndex,
          [this](int i) {
            std::string label = recon::tether::proximityLabel(devices[i].rssi);
            if (!devices[i].name.empty()) label += "  " + devices[i].name;
            return label;
          },
          [this](int i) { return devices[i].mac + "  " + std::to_string(devices[i].rssi) + "dBm"; });
    }
    const auto labels = mappedInput.mapLabels(tr(STR_EXIT), "Pair", "^", "v");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  // MONITORING and ALERT share the phone identity header.
  const std::string phoneLabel = !targetName.empty() ? targetName : targetMac;

  if (state == ALERT) {
    GUI.drawHeader(renderer, headerRect, "BLE Leash", "OUT OF RANGE");
    const int centerY = pageHeight / 2;
    renderer.drawCenteredText(UI_12_FONT_ID, centerY - 40, "** DEVICE OUT OF RANGE **", true, EpdFontFamily::BOLD);
    renderer.drawCenteredText(UI_10_FONT_ID, centerY, phoneLabel.c_str());
    const unsigned long agoS = lastSeenTime ? (millis() - lastSeenTime) / 1000 : 0;
    char agoBuf[40];
    snprintf(agoBuf, sizeof(agoBuf), "Last seen %lus ago", agoS);
    renderer.drawCenteredText(UI_10_FONT_ID, centerY + 34, agoBuf);
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Resume", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  // MONITORING
  GUI.drawHeader(renderer, headerRect, "BLE Leash", phoneLabel.c_str());
  const int leftPad = metrics.contentSidePadding;
  const int centerY = pageHeight / 2;

  if (!targetSeen) {
    renderer.drawCenteredText(UI_12_FONT_ID, centerY, "Searching...");
  } else {
    char rssiBuf[32];
    snprintf(rssiBuf, sizeof(rssiBuf), "%d dBm  (%s)", currentRssi, recon::tether::proximityLabel(currentRssi));
    renderer.drawCenteredText(UI_12_FONT_ID, centerY - 50, "In range", true, EpdFontFamily::BOLD);
    renderer.drawCenteredText(UI_10_FONT_ID, centerY - 16, rssiBuf);

    const int barMaxWidth = pageWidth - leftPad * 2;
    const int barHeight = 26;
    const int barY = centerY + 6;
    const int filledWidth = static_cast<int>(rssiToFraction(currentRssi) * static_cast<float>(barMaxWidth));
    renderer.drawRect(leftPad, barY, barMaxWidth, barHeight, true);
    if (filledWidth > 2) renderer.fillRect(leftPad + 1, barY + 1, filledWidth - 2, barHeight - 2, true);

    const unsigned long agoS = lastSeenTime ? (millis() - lastSeenTime) / 1000 : 0;
    char agoBuf[40];
    snprintf(agoBuf, sizeof(agoBuf), "Last seen %lus ago", agoS);
    renderer.drawCenteredText(SMALL_FONT_ID, barY + barHeight + 18, agoBuf);
  }

  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), "Re-pair", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
