#include "WardrivingActivity.h"

#include <EpdFontFamily.h>
#include <HalStorage.h>
#include <I18n.h>
#include <Logging.h>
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
#include "util/ButtonNavigator.h"

namespace {
constexpr uint32_t kBannerMs = 4000;

const char* encryptionString(const wifi_auth_mode_t type) {
  switch (type) {
    case WIFI_AUTH_OPEN:
      return tr(STR_WARDRIVE_ENC_OPEN);
    case WIFI_AUTH_WEP:
      return tr(STR_WARDRIVE_ENC_WEP);
    case WIFI_AUTH_WPA_PSK:
      return tr(STR_WARDRIVE_ENC_WPA);
    case WIFI_AUTH_WPA2_PSK:
      return tr(STR_WARDRIVE_ENC_WPA2);
    case WIFI_AUTH_WPA_WPA2_PSK:
      return tr(STR_WARDRIVE_ENC_WPA_WPA2);
    case WIFI_AUTH_WPA3_PSK:
      return tr(STR_WARDRIVE_ENC_WPA3);
    case WIFI_AUTH_WPA2_WPA3_PSK:
      return tr(STR_WARDRIVE_ENC_WPA2_WPA3);
    default:
      return tr(STR_WARDRIVE_ENC_OTHER);
  }
}

const char* displaySsid(const recon::SeenNetwork& network) {
  return network.ssid.empty() ? tr(STR_WARDRIVE_HIDDEN) : network.ssid.c_str();
}
}  // namespace

void WardrivingActivity::onEnter() {
  Activity::onEnter();
  networks.reserve(recon::MAX_WARDRIVE_NETWORKS);
  {
    RenderLock lock;
    logging = false;
    scanRequested = false;
    scanFailed = false;
    networkLimitHit = false;
    networks.clear();
    selectorIndex = 0;
    listTop = 0;
    scanCount = 0;
    lastScanMs = 0;
    filename.clear();
    bannerMsg.clear();
    bannerUntilMs = 0;
  }
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  requestUpdate();
}

void WardrivingActivity::onExit() {
  Activity::onExit();
  // Tear down directly without a RenderLock: onExit runs with the render mutex held, so
  // acquiring it here (as stopLogging does) deadlocks the device. The Back handler already
  // stopped logging in loop context before finish().
  logging = false;
  scanRequested = false;
  WiFi.scanDelete();
  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_OFF);
}

void WardrivingActivity::startLogging() {
  {
    RenderLock lock;
    networks.clear();
    selectorIndex = 0;
    listTop = 0;
    scanCount = 0;
    networkLimitHit = false;
    scanFailed = false;
    filename.clear();
  }
  Storage.mkdir("/recon", true);
  char path[64];
  snprintf(path, sizeof(path), "/recon/wardrive_%lu.csv", static_cast<unsigned long>(millis()));
  const std::string nextFilename = path;
  if (!Storage.writeFile(path, "SSID,BSSID,RSSI,Channel,Encryption,FirstSeen_ms\n")) {
    RenderLock lock;
    logging = false;
    bannerMsg = tr(STR_WARDRIVE_FILE_FAILED);
    bannerUntilMs = static_cast<uint32_t>(millis()) + kBannerMs;
    lock.unlock();
    requestUpdate();
    return;
  }

  {
    RenderLock lock;
    filename = nextFilename;
    logging = true;
    bannerMsg.clear();
    bannerUntilMs = 0;
  }
  WiFi.scanDelete();
  startScan();
  requestUpdate();
}

void WardrivingActivity::stopLogging() {
  bool wasLogging;
  std::size_t count;
  {
    RenderLock lock;
    wasLogging = logging;
    logging = false;
    scanRequested = false;
    count = networks.size();
  }
  if (!wasLogging) return;
  WiFi.scanDelete();
  LOG_DBG("WARD", "Stopped logging. %u unique networks.", static_cast<unsigned>(count));
}

void WardrivingActivity::startScan() {
  WiFi.scanDelete();
  WiFi.scanNetworks(true);  // async
  scanRequested = true;
}

bool WardrivingActivity::appendNetworkToCsv(const recon::SeenNetwork& network) {
  HalFile file = Storage.open(filename.c_str(), O_WRONLY | O_CREAT | O_APPEND);
  if (!file) return false;

  const std::string line = recon::csvField(network.ssid) + "," + recon::csvField(network.bssid) + "," +
                           std::to_string(network.rssi) + "," + std::to_string(network.channel) + "," +
                           recon::csvField(encryptionString(static_cast<wifi_auth_mode_t>(network.encType))) + "," +
                           std::to_string(network.firstSeenMs) + "\n";
  const bool written = file.write(reinterpret_cast<const uint8_t*>(line.data()), line.size()) == line.size();
  if (written) file.flush();
  file.close();
  return written;
}

void WardrivingActivity::processScanResults() {
  const int16_t result = WiFi.scanComplete();
  if (result == WIFI_SCAN_RUNNING) return;
  scanRequested = false;

  const uint32_t nowMs = static_cast<uint32_t>(millis());
  if (result == WIFI_SCAN_FAILED) {
    WiFi.scanDelete();
    RenderLock lock;
    scanFailed = true;
    lastScanMs = nowMs;
    bannerMsg = tr(STR_WARDRIVE_SCAN_FAILED);
    bannerUntilMs = nowMs + kBannerMs;
    lock.unlock();
    requestUpdate();
    return;
  }

  std::vector<recon::WardriveObservation> observations;
  if (result > 0) {
    observations.reserve(static_cast<std::size_t>(result));
    for (int i = 0; i < result; i++) {
      recon::WardriveObservation observed;
      observed.ssid = WiFi.SSID(i).c_str();
      observed.rssi = WiFi.RSSI(i);
      observed.channel = static_cast<uint8_t>(WiFi.channel(i));
      observed.encType = static_cast<uint8_t>(WiFi.encryptionType(i));
      const uint8_t* bssid = WiFi.BSSID(i);
      if (!bssid) continue;
      char mac[18];
      recon::macToString(bssid, mac, sizeof(mac));
      observed.bssid = mac;
      observations.push_back(std::move(observed));
    }
  }
  WiFi.scanDelete();

  std::vector<recon::SeenNetwork> newlyAdded;
  std::size_t remainingCapacity;
  {
    RenderLock lock;
    remainingCapacity =
        networks.size() < recon::MAX_WARDRIVE_NETWORKS ? recon::MAX_WARDRIVE_NETWORKS - networks.size() : 0;
  }
  newlyAdded.reserve(std::min(observations.size(), remainingCapacity));
  {
    RenderLock lock;
    bool overflow = false;
    recon::mergeWardriveScan(observations, nowMs, networks, newlyAdded, overflow);
    networkLimitHit |= overflow || networks.size() >= recon::MAX_WARDRIVE_NETWORKS;
    scanCount++;
    lastScanMs = nowMs;
    scanFailed = false;
    bannerMsg.clear();
    bannerUntilMs = 0;
    if (selectorIndex >= static_cast<int>(networks.size())) {
      selectorIndex = networks.empty() ? 0 : static_cast<int>(networks.size()) - 1;
    }
  }

  for (const recon::SeenNetwork& network : newlyAdded) {
    if (appendNetworkToCsv(network)) continue;
    LOG_ERR("WARD", "Failed to append wardrive log entry");
    stopLogging();
    RenderLock lock;
    bannerMsg = tr(STR_WARDRIVE_FILE_FAILED);
    bannerUntilMs = static_cast<uint32_t>(millis()) + kBannerMs;
    break;
  }
  requestUpdate();
}

void WardrivingActivity::loop() {
  if (scanRequested) processScanResults();

  bool currentlyLogging;
  int count;
  {
    RenderLock lock;
    currentlyLogging = logging;
    count = static_cast<int>(networks.size());
  }

  const bool swap = mappedInput.isNavDirectionSwapped();
  const auto scrollNext = swap ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
  const auto scrollPrev = swap ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
  // The bottom Left/Right keys mirror the side keys (their hints show up/down), discrete.
  const auto scrollNextAlt = swap ? MappedInputManager::Button::Left : MappedInputManager::Button::Right;
  const auto scrollPrevAlt = swap ? MappedInputManager::Button::Right : MappedInputManager::Button::Left;
  if (count > 0 && (mappedInput.wasReleased(scrollNext) || mappedInput.wasReleased(scrollNextAlt))) {
    RenderLock lock;
    selectorIndex = ButtonNavigator::nextIndex(selectorIndex, count);
    lock.unlock();
    requestUpdate();
  }
  if (count > 0 && (mappedInput.wasReleased(scrollPrev) || mappedInput.wasReleased(scrollPrevAlt))) {
    RenderLock lock;
    selectorIndex = ButtonNavigator::previousIndex(selectorIndex, count);
    lock.unlock();
    requestUpdate();
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    if (currentlyLogging) {
      stopLogging();
    } else {
      startLogging();
    }
    requestUpdate();
    return;
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
    stopLogging();
    finish();
    return;
  }

  {
    RenderLock lock;
    currentlyLogging = logging;
  }
  if (currentlyLogging && !scanRequested && static_cast<uint32_t>(millis() - lastScanMs) >= SCAN_INTERVAL_MS) {
    startScan();
  }
}

void WardrivingActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;
  renderer.clearScreen();

  char subtitle[64];
  if (logging) {
    snprintf(subtitle, sizeof(subtitle), tr(STR_WARDRIVE_LOGGING_COUNT), static_cast<unsigned>(networks.size()),
             static_cast<unsigned>(scanCount));
  } else {
    snprintf(subtitle, sizeof(subtitle), tr(STR_WARDRIVE_STOPPED_COUNT), static_cast<unsigned>(networks.size()));
  }
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_WARDRIVE_TITLE),
                 subtitle);

  const int topLineHeight = filename.empty() ? 18 : 36;
  if (!filename.empty()) {
    renderer.drawText(SMALL_FONT_ID, metrics.contentSidePadding, contentTop,
                      (std::string(tr(STR_WARDRIVE_LOG_FILE)) + filename).c_str());
  }
  renderer.drawText(SMALL_FONT_ID, metrics.contentSidePadding, contentTop + (filename.empty() ? 0 : 18),
                    tr(STR_WARDRIVE_NO_GPS_NOTE));

  if (networks.empty()) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2,
                              logging ? tr(STR_WARDRIVE_SCANNING) : tr(STR_WARDRIVE_START_HINT));
  } else {
    recon::drawScrollList(
        renderer, contentTop + topLineHeight, contentHeight - topLineHeight - 20, static_cast<int>(networks.size()),
        listTop, selectorIndex, [this](const int i) { return std::string(displaySsid(networks[i])); },
        [this](const int i) {
          const recon::SeenNetwork& network = networks[i];
          char detail[72];
          snprintf(detail, sizeof(detail), tr(STR_WARDRIVE_ROW_FORMAT), network.bssid.c_str(), network.rssi,
                   static_cast<unsigned>(network.channel),
                   encryptionString(static_cast<wifi_auth_mode_t>(network.encType)));
          return std::string(detail);
        });
  }

  if (networkLimitHit || scanFailed || (!bannerMsg.empty() && static_cast<uint32_t>(millis()) < bannerUntilMs)) {
    const char* notice = !bannerMsg.empty() && static_cast<uint32_t>(millis()) < bannerUntilMs ? bannerMsg.c_str()
                         : networkLimitHit ? tr(STR_WARDRIVE_LIMIT_NOTE)
                                           : tr(STR_WARDRIVE_SCAN_FAILED);
    renderer.drawText(SMALL_FONT_ID, metrics.contentSidePadding, pageHeight - metrics.buttonHintsHeight - 18, notice);
  }

  const auto labels =
      mappedInput.mapLabels(tr(STR_EXIT), logging ? tr(STR_WARDRIVE_STOP) : tr(STR_WARDRIVE_START), "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
