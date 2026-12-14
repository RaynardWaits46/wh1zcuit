#include "MdnsBrowserActivity.h"

#include <ESPmDNS.h>
#include <EpdFontFamily.h>
#include <GfxRenderer.h>
#include <HalStorage.h>
#include <I18n.h>
#include <WiFi.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <string>

#include "MappedInputManager.h"
#include "ReconListView.h"
#include "activities/RenderLock.h"
#include "activities/network/WifiSelectionActivity.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "util/ButtonNavigator.h"

// ---- static data ----

const MdnsBrowserActivity::ServiceType MdnsBrowserActivity::SERVICE_TYPES[NUM_SERVICES] = {
    {"_http._tcp", "Web Servers", "HTTP services, routers, IoT dashboards"},
    {"_https._tcp", "Secure Web", "HTTPS services"},
    {"_printer._tcp", "Printers", "Network printers (IPP/AirPrint)"},
    {"_ipp._tcp", "IPP Printers", "Internet Printing Protocol"},
    {"_googlecast._tcp", "Chromecast", "Google Cast devices"},
    {"_sonos._tcp", "Sonos", "Sonos speakers"},
    {"_homeassistant._tcp", "Home Assistant", "Home automation"},
    {"_mqtt._tcp", "MQTT Brokers", "IoT message brokers"},
    {"_ssh._tcp", "SSH Servers", "Secure Shell services"},
    {"_ftp._tcp", "FTP Servers", "File Transfer Protocol"},
};

// Parse "_http._tcp" into type="http", proto="tcp". Returns false on bad format.
static bool parseServiceType(const char* full, char* typeOut, size_t typeLen, char* protoOut, size_t protoLen) {
  const char* p = full;
  if (*p == '_') p++;
  const char* dot = strchr(p, '.');
  if (!dot) return false;
  const size_t tLen = static_cast<size_t>(dot - p);
  if (tLen == 0 || tLen >= typeLen) return false;
  memcpy(typeOut, p, tLen);
  typeOut[tLen] = '\0';
  const char* q = dot + 1;
  if (*q == '_') q++;
  const size_t pLen = strlen(q);
  if (pLen == 0 || pLen >= protoLen) return false;
  memcpy(protoOut, q, pLen);
  protoOut[pLen] = '\0';
  return true;
}

// ---- lifecycle ----

void MdnsBrowserActivity::onEnter() {
  Activity::onEnter();
  ensureWifi();
}

void MdnsBrowserActivity::ensureWifi() {
  if (WiFi.status() == WL_CONNECTED) {
    state = SERVICE_SELECT;
    selectorIndex = 0;
    listTop = 0;
    requestUpdate();
    return;
  }
  state = CHECK_WIFI;
  requestUpdate();
  startActivityForResult(std::make_unique<WifiSelectionActivity>(renderer, mappedInput),
                         [this](const ActivityResult& result) {
                           if (!result.isCancelled && WiFi.status() == WL_CONNECTED) {
                             state = SERVICE_SELECT;
                             selectorIndex = 0;
                             listTop = 0;
                             requestUpdate();
                           } else {
                             finish();
                           }
                         });
}

void MdnsBrowserActivity::onExit() {
  if (mdnsStarted) {
    MDNS.end();
    mdnsStarted = false;
  }
  if (WiFi.getMode() != WIFI_MODE_NULL) WiFi.disconnect(false);  // tile owns the link it raised
  Activity::onExit();
}

// ---- query ----

void MdnsBrowserActivity::queryService(const char* serviceType) {
  char typeStr[32];
  char protoStr[16];
  if (!parseServiceType(serviceType, typeStr, sizeof(typeStr), protoStr, sizeof(protoStr))) return;

  const int n = MDNS.queryService(typeStr, protoStr);
  for (int i = 0; i < n; i++) {
    if (static_cast<int>(results.size()) >= 50) break;

    std::string ip = MDNS.address(i).toString().c_str();
    const uint16_t port = MDNS.port(i);

    const bool dup = std::any_of(results.begin(), results.end(),
                                 [&](const ServiceResult& r) { return r.ip == ip && r.port == port; });
    if (dup) continue;

    ServiceResult sr;
    sr.hostname = MDNS.hostname(i).c_str();
    sr.ip = std::move(ip);
    sr.port = port;
    sr.serviceType = serviceType;
    sr.instanceName = MDNS.instanceName(i).c_str();
    results.push_back(std::move(sr));
  }
}

void MdnsBrowserActivity::startDiscovery(int serviceIdx) {
  state = BROWSING;
  results.clear();
  requestUpdate(true);  // show "Browsing..." before the blocking query

  if (!mdnsStarted) {
    MDNS.begin("crosspoint");
    mdnsStarted = true;
  }
  queryService(SERVICE_TYPES[serviceIdx].type);

  state = RESULTS;
  selectorIndex = 0;
  listTop = 0;
  requestUpdate();
}

void MdnsBrowserActivity::startDiscoveryAll() {
  state = BROWSING;
  results.clear();
  requestUpdate(true);

  if (!mdnsStarted) {
    MDNS.begin("crosspoint");
    mdnsStarted = true;
  }
  for (int i = 0; i < NUM_SERVICES; i++) queryService(SERVICE_TYPES[i].type);

  state = RESULTS;
  selectorIndex = 0;
  listTop = 0;
  requestUpdate();
}

// ---- save ----

void MdnsBrowserActivity::saveToCsv() {
  Storage.mkdir("/tools");
  char filename[64];
  snprintf(filename, sizeof(filename), "/tools/mdns_%lu.csv", millis());

  HalFile file = Storage.open(filename, O_WRITE | O_CREAT | O_APPEND);
  if (!file) return;

  file.println("Hostname,IP,Port,ServiceType");
  for (const auto& r : results) {
    file.print(r.hostname.c_str());
    file.print(',');
    file.print(r.ip.c_str());
    file.print(',');
    file.print(r.port);
    file.print(',');
    file.println(r.serviceType.c_str());
  }
  file.close();
}

// ---- input ----

void MdnsBrowserActivity::handleListInput(int& index, int count) {
  if (count <= 0) return;
  const bool swap = mappedInput.isNavDirectionSwapped();
  const auto next = swap ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
  const auto prev = swap ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
  const auto nextAlt = swap ? MappedInputManager::Button::Left : MappedInputManager::Button::Right;
  const auto prevAlt = swap ? MappedInputManager::Button::Right : MappedInputManager::Button::Left;
  if (mappedInput.wasReleased(next) || mappedInput.wasReleased(nextAlt)) {
    index = ButtonNavigator::nextIndex(index, count);
    requestUpdate();
  }
  if (mappedInput.wasReleased(prev) || mappedInput.wasReleased(prevAlt)) {
    index = ButtonNavigator::previousIndex(index, count);
    requestUpdate();
  }
}

void MdnsBrowserActivity::loop() {
  using B = MappedInputManager::Button;

  switch (state) {
    case CHECK_WIFI:
      break;  // handled by the WifiSelection result callback

    case SERVICE_SELECT:
      handleListInput(selectorIndex, NUM_SERVICES + 1);
      if (mappedInput.wasReleased(B::Confirm)) {
        if (selectorIndex == 0) {
          startDiscoveryAll();
        } else {
          startDiscovery(selectorIndex - 1);
        }
        return;
      }
      if (mappedInput.wasReleased(B::Back)) finish();
      break;

    case BROWSING:
      break;  // blocking scan; nothing to poll

    case RESULTS:
      handleListInput(selectorIndex, static_cast<int>(results.size()));
      if (mappedInput.wasReleased(B::Confirm)) {
        if (mappedInput.getHeldTime() >= 500) {
          saveToCsv();
          requestUpdate();
        } else if (!results.empty()) {
          detailIndex = selectorIndex;
          state = DETAIL;
          requestUpdate();
        }
        return;
      }
      if (mappedInput.wasReleased(B::Back)) {
        state = SERVICE_SELECT;
        selectorIndex = 0;
        listTop = 0;
        requestUpdate();
      }
      break;

    case DETAIL:
      if (mappedInput.wasReleased(B::Back)) {
        state = RESULTS;
        requestUpdate();
      }
      break;
  }
}

// ---- render ----

void MdnsBrowserActivity::render(RenderLock&&) {
  renderer.clearScreen();
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const Rect headerRect{0, metrics.topPadding, pageWidth, metrics.headerHeight};
  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;

  switch (state) {
    case CHECK_WIFI:
      GUI.drawHeader(renderer, headerRect, "mDNS Browser");
      renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, "Connecting to WiFi...");
      break;

    case SERVICE_SELECT: {
      GUI.drawHeader(renderer, headerRect, "mDNS Browser", "Pick a service");
      recon::drawScrollList(
          renderer, contentTop, contentHeight, NUM_SERVICES + 1, listTop, selectorIndex,
          [](int index) -> std::string {
            if (index == 0) return "Scan All Services";
            const auto& st = SERVICE_TYPES[index - 1];
            return std::string(st.label) + " (" + st.type + ")";
          },
          [](int index) -> std::string {
            if (index == 0) return "Query every service type";
            return SERVICE_TYPES[index - 1].description;
          });
      const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Scan", "^", "v");
      GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
      break;
    }

    case BROWSING:
      GUI.drawHeader(renderer, headerRect, "mDNS Browser");
      renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, "Browsing services...");
      break;

    case RESULTS: {
      char subtitleBuf[24];
      snprintf(subtitleBuf, sizeof(subtitleBuf), "%d found", static_cast<int>(results.size()));
      GUI.drawHeader(renderer, headerRect, "mDNS Results", subtitleBuf);

      if (results.empty()) {
        renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, "No services found");
      } else {
        recon::drawScrollList(
            renderer, contentTop, contentHeight, static_cast<int>(results.size()), listTop, selectorIndex,
            [this](int index) -> std::string {
              const auto& r = results[index];
              return r.hostname.empty() ? r.ip : r.hostname;
            },
            [this](int index) -> std::string {
              const auto& r = results[index];
              const char* svcFull = r.serviceType.c_str();
              const char* svcStart = (svcFull[0] == '_') ? svcFull + 1 : svcFull;
              const char* dot = strchr(svcStart, '.');
              char shortSvc[24] = {};
              if (dot) {
                size_t len = static_cast<size_t>(dot - svcStart);
                if (len >= sizeof(shortSvc)) len = sizeof(shortSvc) - 1;
                memcpy(shortSvc, svcStart, len);
              } else {
                strncpy(shortSvc, svcStart, sizeof(shortSvc) - 1);
              }
              char buf[64];
              snprintf(buf, sizeof(buf), "%s:%u [%s]", r.ip.c_str(), r.port, shortSvc);
              return buf;
            });
      }
      const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Detail", "^", "v");
      GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
      break;
    }

    case DETAIL: {
      if (detailIndex < 0 || detailIndex >= static_cast<int>(results.size())) break;
      const auto& r = results[detailIndex];
      const std::string headerTitle = r.hostname.empty() ? r.ip : r.hostname;
      GUI.drawHeader(renderer, headerRect, headerTitle.c_str());

      const int leftPad = metrics.contentSidePadding;
      int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 20;
      const int lineH = 45;

      renderer.drawText(SMALL_FONT_ID, leftPad, y, "Hostname", true, EpdFontFamily::BOLD);
      y += 22;
      renderer.drawText(UI_10_FONT_ID, leftPad, y, r.hostname.empty() ? "(none)" : r.hostname.c_str());
      y += lineH;
      renderer.drawText(SMALL_FONT_ID, leftPad, y, "IP", true, EpdFontFamily::BOLD);
      y += 22;
      renderer.drawText(UI_10_FONT_ID, leftPad, y, r.ip.c_str());
      y += lineH;
      char portBuf[12];
      snprintf(portBuf, sizeof(portBuf), "%u", r.port);
      renderer.drawText(SMALL_FONT_ID, leftPad, y, "Port", true, EpdFontFamily::BOLD);
      y += 22;
      renderer.drawText(UI_10_FONT_ID, leftPad, y, portBuf);
      y += lineH;
      renderer.drawText(SMALL_FONT_ID, leftPad, y, "Service Type", true, EpdFontFamily::BOLD);
      y += 22;
      renderer.drawText(UI_10_FONT_ID, leftPad, y, r.serviceType.c_str());
      y += lineH;
      renderer.drawText(SMALL_FONT_ID, leftPad, y, "Instance", true, EpdFontFamily::BOLD);
      y += 22;
      renderer.drawText(UI_10_FONT_ID, leftPad, y, r.instanceName.empty() ? "(none)" : r.instanceName.c_str());

      const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
      GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
      break;
    }
  }

  renderer.displayBuffer();
}
