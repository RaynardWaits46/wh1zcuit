#include "WardrivingActivity.h"

#include <EpdFontFamily.h>
#include <HalStorage.h>
#include <I18n.h>
#include <Logging.h>
#include <TrustedTime.h>
#include <WiFi.h>
#ifdef FREEINK_DEVICE_X4CLASSIC
#include <BlePageTurner.h>
#include <esp_wifi.h>
#endif

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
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

#ifdef FREEINK_DEVICE_X4CLASSIC
const char* authToken(wifi_auth_mode_t type) {
  switch (type) {
    case WIFI_AUTH_OPEN:
      return "OPEN";
    case WIFI_AUTH_WEP:
      return "WEP";
    case WIFI_AUTH_WPA_PSK:
      return "WPA";
    case WIFI_AUTH_WPA2_PSK:
      return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK:
      return "WPA2";
    case WIFI_AUTH_WPA3_PSK:
      return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK:
      return "WPA2_WPA3";
    default:
      return "UNKNOWN";
  }
}
#endif
// Dedup table for the SD log. 32768 slots (256 KB, PSRAM on the X4C) log up to
// 24576 networks per session; boards without PSRAM keep a small internal table.
#ifdef FREEINK_DEVICE_X4CLASSIC
constexpr std::size_t LOG_TABLE_SLOTS = 32768;
#else
constexpr std::size_t LOG_TABLE_SLOTS = 1024;
#endif
constexpr std::size_t FALLBACK_LOG_TABLE_SLOTS = 1024;

// Local time from the reader's timezone setting, so files sort and read by date.
// Falls back to seconds since boot when the clock has never been set.
std::string logFileName() {
  char path[64];
  const int64_t now = trustedtime::trustedNow();
  if (now == 0) {
    snprintf(path, sizeof(path), "/recon/wardrive_uptime%lu.csv", static_cast<unsigned long>(millis() / 1000));
    return path;
  }
  const time_t t = static_cast<time_t>(now);
  tm parts{};
  localtime_r(&t, &parts);
  strftime(path, sizeof(path), "/recon/wardrive_%Y-%m-%d_%H%M%S.csv", &parts);
  return path;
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
#ifdef FREEINK_DEVICE_X4CLASSIC
  bridgeInitPending = true;
  bridgeWaitingForTurner = false;
  bridgeError = false;
  bridgeWasConnected = false;
  bridgeWasBleMode = false;
  streamCursor = 0;
#endif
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
  logged.release();
#ifdef FREEINK_DEVICE_X4CLASSIC
  if (scanRequested) esp_wifi_scan_stop();
#endif
  scanRequested = false;
  WiFi.scanDelete();
#ifdef FREEINK_DEVICE_X4CLASSIC
  bridge.stop();
#endif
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
#ifdef FREEINK_DEVICE_X4CLASSIC
  streamCursor = 0;
#endif
  {
    RenderLock lock;
    if (!logged.reserve(LOG_TABLE_SLOTS)) {
      LOG_ERR("WARD", "Log table allocation failed; using the small table");
      logged.reserve(FALLBACK_LOG_TABLE_SLOTS);
    }
  }
  Storage.mkdir("/recon", true);
  const std::string nextFilename = logFileName();
  if (!Storage.writeFile(nextFilename.c_str(), "SSID,BSSID,RSSI,Channel,Encryption,FirstSeen_ms\n")) {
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
#ifdef FREEINK_DEVICE_X4CLASSIC
  bridge.setCaptureEnabled(true);
#endif
  WiFi.scanDelete();
#ifdef FREEINK_DEVICE_X4CLASSIC
  if (!bridge.isBleMode()) startScan();
#else
  startScan();
#endif
  requestUpdate();
}

void WardrivingActivity::stopLogging() {
  bool wasLogging;
#ifdef FREEINK_DEVICE_X4CLASSIC
  bool wasScanning;
#endif
  std::size_t count;
  {
    RenderLock lock;
    wasLogging = logging;
#ifdef FREEINK_DEVICE_X4CLASSIC
    wasScanning = scanRequested;
#endif
    logging = false;
    scanRequested = false;
    count = networks.size();
  }
  if (!wasLogging) return;
#ifdef FREEINK_DEVICE_X4CLASSIC
  bridge.setCaptureEnabled(false);
  if (wasScanning) esp_wifi_scan_stop();
#endif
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

#ifdef FREEINK_DEVICE_X4CLASSIC
  bridge.noteScan();
  if (!observations.empty()) {
    const std::size_t start = streamCursor % observations.size();
    for (std::size_t i = 0; i < observations.size(); ++i) {
      const recon::WardriveObservation& ap = observations[(start + i) % observations.size()];
      if (!bridge.publishAp(nowMs, ap.bssid, ap.ssid, ap.rssi, ap.channel,
                            authToken(static_cast<wifi_auth_mode_t>(ap.encType))))
        break;
      ++streamCursor;
    }
  }
#endif

  std::vector<recon::SeenNetwork> newlyAdded;
  newlyAdded.reserve(observations.size());
  {
    RenderLock lock;
    bool overflow = false;
    recon::mergeWardriveScan(observations, nowMs, logged, networks, newlyAdded, overflow);
    networkLimitHit |= overflow;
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
#ifdef FREEINK_DEVICE_X4CLASSIC
  if (bridgeInitPending) {
    const bleturner::Status status = bleturner::status();
    const bool turnerBusy =
        status.compiledIn && (status.running || status.starting || status.stopping || status.connecting);
    // Say why the bridge is waiting instead of sitting on "starting" forever.
    if (turnerBusy != bridgeWaitingForTurner) {
      {
        RenderLock lock;
        bridgeWaitingForTurner = turnerBusy;
      }
      requestUpdate();
    }
    if (!turnerBusy) {
      const bool failed = !bridge.begin();
      {
        RenderLock lock;
        bridgeInitPending = false;
        bridgeError = failed;
      }
      requestUpdate();
    }
  }
  bridge.tick();
  const bool bridgeBleMode = bridge.isBleMode();
  if (bridgeBleMode != bridgeWasBleMode) {
    bridgeWasBleMode = bridgeBleMode;
    dualWifiNext = false;
    if (bridgeBleMode) {
      if (scanRequested) {
        esp_wifi_scan_stop();
        WiFi.scanDelete();
        scanRequested = false;
      }
    } else {
      lastScanMs = static_cast<uint32_t>(millis()) - SCAN_INTERVAL_MS;
    }
    requestUpdate();
  }
  // Bluetooth mode runs one radio job at a time. With DUAL_SCAN, each finished
  // BLE scan hands the next slot to a Wi-Fi sweep, so both feeds keep moving.
  if (bridgeBleMode && !scanRequested && !bridge.isBleScanning()) {
    if (WardriveGoBridge::DUAL_SCAN && dualWifiNext && bridge.isCaptureEnabled()) {
      dualWifiNext = false;
      startScan();
    } else {
      bridge.serviceBleScan(WardriveGoBridge::DUAL_SCAN ? WardriveGoBridge::DUAL_BLE_SCAN_MS
                                                        : WardriveGoBridge::BLE_SCAN_MS);
      if (bridge.isBleScanning()) dualWifiNext = true;
    }
  }
  const bool bridgeConnected = bridge.isConnected();
  if (bridgeConnected != bridgeWasConnected) {
    bridgeWasConnected = bridgeConnected;
    requestUpdate();
  }
#endif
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
#ifdef FREEINK_DEVICE_X4CLASSIC
    bridge.stop();
#endif
    finish();
    return;
  }

  {
    RenderLock lock;
    currentlyLogging = logging;
  }
  if (currentlyLogging && !scanRequested &&
#ifdef FREEINK_DEVICE_X4CLASSIC
      !bridge.isBleMode() &&
#endif
      static_cast<uint32_t>(millis() - lastScanMs) >= SCAN_INTERVAL_MS) {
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
#ifdef FREEINK_DEVICE_X4CLASSIC
    snprintf(subtitle, sizeof(subtitle), tr(STR_WARDRIVE_GO_LOGGING_COUNT), static_cast<unsigned>(logged.size()),
             static_cast<unsigned>(scanCount));
#else
    snprintf(subtitle, sizeof(subtitle), tr(STR_WARDRIVE_LOGGING_COUNT), static_cast<unsigned>(logged.size()),
             static_cast<unsigned>(scanCount));
#endif
  } else {
#ifdef FREEINK_DEVICE_X4CLASSIC
    snprintf(subtitle, sizeof(subtitle), tr(STR_WARDRIVE_GO_STOPPED_COUNT), static_cast<unsigned>(logged.size()));
#else
    snprintf(subtitle, sizeof(subtitle), tr(STR_WARDRIVE_STOPPED_COUNT), static_cast<unsigned>(logged.size()));
#endif
  }
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_WARDRIVE_TITLE),
                 subtitle);

  int topLineHeight = filename.empty() ? 18 : 36;
  if (!filename.empty()) {
    renderer.drawText(SMALL_FONT_ID, metrics.contentSidePadding, contentTop,
                      (std::string(tr(STR_WARDRIVE_LOG_FILE)) + filename).c_str());
  }
#ifdef FREEINK_DEVICE_X4CLASSIC
  renderer.drawText(SMALL_FONT_ID, metrics.contentSidePadding, contentTop + (filename.empty() ? 0 : 18),
                    tr(STR_WARDRIVE_GO_GPS_NOTE));
  const char* bridgeStatus = bridgeError              ? tr(STR_WARDRIVE_GO_ERROR)
                             : bridgeWaitingForTurner ? tr(STR_WARDRIVE_GO_TURNER_BUSY)
                             : bridgeInitPending      ? tr(STR_WARDRIVE_GO_STARTING)
                             : bridge.isBleMode()     ? !logging                      ? tr(STR_WARDRIVE_GO_BLE_READY)
                                                        : WardriveGoBridge::DUAL_SCAN ? tr(STR_WARDRIVE_GO_DUAL_MODE)
                                                        : bridge.isBleScanning()      ? tr(STR_WARDRIVE_GO_BLE_MODE)
                                                                                      : tr(STR_WARDRIVE_GO_BLE_WAIT)
                                 : bridge.isConnected() ? tr(STR_WARDRIVE_GO_CONNECTED)
                                                      : tr(STR_WARDRIVE_GO_ADVERTISING);
  renderer.drawText(SMALL_FONT_ID, metrics.contentSidePadding, contentTop + topLineHeight, bridgeStatus);
  topLineHeight += 18;
  if (logging && bridge.isBleMode()) {
    char bleLine[64];
    snprintf(bleLine, sizeof(bleLine), tr(STR_WARDRIVE_GO_BLE_LAST_SCAN),
             static_cast<unsigned>(bridge.lastBleScanSeen()), static_cast<unsigned>(bridge.lastBleScanDropped()));
    renderer.drawText(SMALL_FONT_ID, metrics.contentSidePadding, contentTop + topLineHeight, bleLine);
    topLineHeight += 18;
  }
#else
  renderer.drawText(SMALL_FONT_ID, metrics.contentSidePadding, contentTop + (filename.empty() ? 0 : 18),
                    tr(STR_WARDRIVE_NO_GPS_NOTE));
#endif

  if (networks.empty()) {
#ifdef FREEINK_DEVICE_X4CLASSIC
    const char* emptyText = logging && bridge.isBleMode() ? bridge.isBleScanning() ? tr(STR_WARDRIVE_GO_BLE_SCANNING)
                                                                                   : tr(STR_WARDRIVE_GO_BLE_WAIT)
                            : logging ? tr(STR_WARDRIVE_SCANNING)
                                                          : tr(STR_WARDRIVE_START_HINT);
#else
    const char* emptyText = logging ? tr(STR_WARDRIVE_SCANNING) : tr(STR_WARDRIVE_START_HINT);
#endif
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, emptyText);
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
