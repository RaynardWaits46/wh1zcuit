#include "HostScannerActivity.h"

#include <EpdFontFamily.h>
#include <HalStorage.h>
#include <I18n.h>
#include <WiFi.h>
#include <WiFiClient.h>

#include <cstdio>
#include <string>
#include <vector>

#include "HostScan.h"
#include "MappedInputManager.h"
#include "ReconListView.h"
#include "activities/RenderLock.h"
#include "activities/network/WifiSelectionActivity.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "util/ButtonNavigator.h"

namespace {
constexpr unsigned long kCsvHoldMs = 500;
constexpr uint32_t kHostConnectTimeoutMs = 200;
constexpr uint32_t kPortConnectTimeoutMs = 1000;

std::string ipStr(const IPAddress& ip) { return recon::hostscan::ipToString(ip[0], ip[1], ip[2], ip[3]); }
}  // namespace

using recon::hostscan::hostCountForLastOctetMask;
using recon::hostscan::hostLastOctet;

// ---- lifecycle ----

void HostScannerActivity::onEnter() {
  Activity::onEnter();
  state = CHECKING_WIFI;
  {
    RenderLock lock;
    hosts.clear();
  }
  selectorIndex = 0;
  listTop = 0;
  scanProgress = 0;
  selectedHost = -1;
  requestUpdate();

  // CrossPoint connects on demand rather than holding a station link, so bring one
  // up through the normal WiFi picker when we are not already associated.
  if (WiFi.status() == WL_CONNECTED) {
    startHostScan();
  } else {
    startActivityForResult(std::make_unique<WifiSelectionActivity>(renderer, mappedInput),
                           [this](const ActivityResult& result) {
                             if (!result.isCancelled && WiFi.status() == WL_CONNECTED) {
                               startHostScan();
                             } else {
                               finish();
                             }
                           });
  }
}

void HostScannerActivity::onExit() {
  Activity::onExit();
  hosts.clear();
  powerSaveGuard.reset();
  // Match CrossPoint's network activities: this tile owns the connection it brought
  // up, so it drops it on exit. onExit runs under the framework's render lock.
  if (WiFi.getMode() != WIFI_MODE_NULL) WiFi.disconnect(false);
}

// ---- host sweep ----

void HostScannerActivity::startHostScan() {
  powerSaveGuard.emplace();
  localIp = WiFi.localIP();
  subnetMask = WiFi.subnetMask();
  {
    RenderLock lock;
    hosts.clear();
  }
  selectorIndex = 0;
  listTop = 0;
  scanProgress = 0;
  scanTotal = hostCountForLastOctetMask(subnetMask[3]);
  state = SCANNING_HOSTS;
}

void HostScannerActivity::scanNextHost() {
  if (scanProgress >= scanTotal) {
    state = HOST_LIST;
    requestUpdate();
    return;
  }
  scanProgress++;
  const uint8_t last = hostLastOctet(localIp[3], subnetMask[3], scanProgress);
  const IPAddress target(localIp[0], localIp[1], localIp[2], last);
  if (target != localIp) {
    WiFiClient client;
    client.setTimeout(kHostConnectTimeoutMs);
    if (client.connect(target, 80)) {
      client.stop();
      Host host;
      host.ip = target;
      RenderLock lock;
      hosts.push_back(std::move(host));
    }
  }
  if (scanProgress % 10 == 0 || scanProgress >= scanTotal) requestUpdate();
}

// ---- port scan ----

void HostScannerActivity::startPortScan(int hostIndex) {
  selectedHost = hostIndex;
  portScanProgress = 0;
  {
    RenderLock lock;
    hosts[hostIndex].openPorts.clear();
  }
  state = PORT_SCANNING;
}

void HostScannerActivity::scanNextPort() {
  if (portScanProgress >= NUM_PORTS) {
    state = PORT_RESULTS;
    requestUpdate();
    return;
  }
  const uint16_t port = COMMON_PORTS[portScanProgress];
  portScanProgress++;

  WiFiClient client;
  client.setTimeout(kPortConnectTimeoutMs);
  if (client.connect(hosts[selectedHost].ip, port)) {
    client.stop();
    RenderLock lock;
    hosts[selectedHost].openPorts.push_back(port);
  }
  requestUpdate();
}

// ---- csv ----

void HostScannerActivity::saveToCsv() {
  Storage.mkdir("/recon", true);
  char filename[48];
  snprintf(filename, sizeof(filename), "/recon/hostscan_%lu.csv", millis());
  String csv = "IP,Open Ports\n";
  for (const auto& host : hosts) {
    csv += ipStr(host.ip).c_str();
    csv += ',';
    for (size_t i = 0; i < host.openPorts.size(); i++) {
      if (i > 0) csv += ';';
      csv += String(host.openPorts[i]);
    }
    csv += '\n';
  }
  Storage.writeFile(filename, csv);
}

// ---- input ----

void HostScannerActivity::loop() {
  if (state == CHECKING_WIFI) {
    // Waiting on the WiFi picker launched in onEnter; its result callback moves us on.
    return;
  }

  if (state == SCANNING_HOSTS) {
    scanNextHost();
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      state = HOST_LIST;
      requestUpdate();
    }
    return;
  }

  if (state == PORT_SCANNING) {
    scanNextPort();
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      state = HOST_LIST;
      requestUpdate();
    }
    return;
  }

  if (state == PORT_RESULTS) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      state = HOST_LIST;
      requestUpdate();
    }
    return;
  }

  // HOST_LIST
  const int count = static_cast<int>(hosts.size());
  const bool swap = mappedInput.isNavDirectionSwapped();
  const auto scrollNext = swap ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
  const auto scrollPrev = swap ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
  if (count > 0 && mappedInput.wasReleased(scrollNext)) {
    selectorIndex = ButtonNavigator::nextIndex(selectorIndex, count);
    requestUpdate();
  }
  if (count > 0 && mappedInput.wasReleased(scrollPrev)) {
    selectorIndex = ButtonNavigator::previousIndex(selectorIndex, count);
    requestUpdate();
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    if (mappedInput.getHeldTime() >= kCsvHoldMs) {
      saveToCsv();
    } else if (!hosts.empty()) {
      startPortScan(selectorIndex);
    }
    requestUpdate();
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
}

// ---- render ----

void HostScannerActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const int pad = metrics.contentSidePadding;

  renderer.clearScreen();
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_HOST_SCANNER));

  if (state == CHECKING_WIFI) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, "Connecting...");
    renderer.displayBuffer();
    return;
  }

  if (state == SCANNING_HOSTS) {
    char progress[48];
    snprintf(progress, sizeof(progress), "%s %d/%d", tr(STR_SCANNING_HOSTS), scanProgress, scanTotal);
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2 - 20, progress);
    char found[32];
    snprintf(found, sizeof(found), "%d hosts found", static_cast<int>(hosts.size()));
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2 + 20, found);
    renderer.displayBuffer();
    return;
  }

  if (state == PORT_SCANNING) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2 - 40, ipStr(hosts[selectedHost].ip).c_str(), true,
                              EpdFontFamily::BOLD);
    char progress[32];
    snprintf(progress, sizeof(progress), "Port %d/%d", portScanProgress, NUM_PORTS);
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, progress);
    char open[24];
    snprintf(open, sizeof(open), "%d open", static_cast<int>(hosts[selectedHost].openPorts.size()));
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2 + 40, open);
    renderer.displayBuffer();
    return;
  }

  if (state == PORT_RESULTS && selectedHost >= 0) {
    const Host& host = hosts[selectedHost];
    int y = metrics.topPadding + metrics.headerHeight + 30;
    renderer.drawText(UI_10_FONT_ID, pad, y, ipStr(host.ip).c_str(), true, EpdFontFamily::BOLD);
    y += 40;
    renderer.drawText(SMALL_FONT_ID, pad, y, tr(STR_OPEN_PORTS), true, EpdFontFamily::BOLD);
    y += 25;
    if (host.openPorts.empty()) {
      renderer.drawText(UI_10_FONT_ID, pad, y, "None");
    } else {
      for (uint16_t port : host.openPorts) {
        renderer.drawText(UI_10_FONT_ID, pad, y, std::to_string(port).c_str());
        y += 25;
      }
    }
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  // HOST_LIST
  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;
  if (hosts.empty()) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, tr(STR_NO_HOSTS));
  } else {
    recon::drawScrollList(
        renderer, contentTop, contentHeight, static_cast<int>(hosts.size()), listTop, selectorIndex,
        [this](int i) { return ipStr(hosts[i].ip); },
        [this](int i) {
          const size_t n = hosts[i].openPorts.size();
          return n == 0 ? std::string("press OK to port-scan") : std::to_string(n) + " open ports";
        });
  }
  const auto labels = mappedInput.mapLabels(tr(STR_BACK), tr(STR_SELECT), "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
