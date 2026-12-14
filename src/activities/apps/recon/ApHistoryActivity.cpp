#include "ApHistoryActivity.h"

#include <EpdFontFamily.h>
#include <HalStorage.h>
#include <I18n.h>
#include <WiFi.h>

#include <algorithm>
#include <cstdio>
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

namespace {
constexpr uint32_t kBannerMs = 4000;

const char* encryptionString(const wifi_auth_mode_t type) {
  switch (type) {
    case WIFI_AUTH_OPEN:
      return tr(STR_AP_HISTORY_ENC_OPEN);
    case WIFI_AUTH_WEP:
      return tr(STR_AP_HISTORY_ENC_WEP);
    case WIFI_AUTH_WPA_PSK:
      return tr(STR_AP_HISTORY_ENC_WPA);
    case WIFI_AUTH_WPA2_PSK:
      return tr(STR_AP_HISTORY_ENC_WPA2);
    case WIFI_AUTH_WPA_WPA2_PSK:
      return tr(STR_AP_HISTORY_ENC_WPA_WPA2);
    case WIFI_AUTH_WPA3_PSK:
      return tr(STR_AP_HISTORY_ENC_WPA3);
    case WIFI_AUTH_WPA2_WPA3_PSK:
      return tr(STR_AP_HISTORY_ENC_WPA2_WPA3);
    default:
      return tr(STR_AP_HISTORY_ENC_OTHER);
  }
}
}  // namespace

void ApHistoryActivity::onEnter() {
  Activity::onEnter();
  state = SCANNING;
  history.clear();
  history.reserve(recon::MAX_AP_HISTORY_ENTRIES);
  selectorIndex = 0;
  listTop = 0;
  scanInProgress = false;
  historyIncomplete = false;
  lastScanStartedMs = 0;
  bannerMsg.clear();
  bannerUntilMs = 0;
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  startScan();
  requestUpdate();
}

void ApHistoryActivity::onExit() {
  Activity::onExit();
  WiFi.scanDelete();
  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_OFF);
  scanInProgress = false;
}

void ApHistoryActivity::startScan() {
  WiFi.scanDelete();
  lastScanStartedMs = static_cast<uint32_t>(millis());
  WiFi.scanNetworks(true);  // async
  scanInProgress = true;
}

void ApHistoryActivity::processScanResults() {
  const int16_t result = WiFi.scanComplete();
  if (result == WIFI_SCAN_RUNNING) return;

  std::vector<recon::ApObservation> found;
  if (result > 0) {
    found.reserve(result);
    for (int i = 0; i < result; i++) {
      recon::ApObservation observed;
      observed.ssid = WiFi.SSID(i).c_str();
      observed.rssi = WiFi.RSSI(i);
      observed.channel = static_cast<uint8_t>(WiFi.channel(i));
      observed.encType = static_cast<uint8_t>(WiFi.encryptionType(i));
      char bssid[18];
      recon::macToString(WiFi.BSSID(i), bssid, sizeof(bssid));
      observed.bssid = bssid;
      found.push_back(std::move(observed));
    }
  }
  WiFi.scanDelete();

  const uint32_t nowMs = static_cast<uint32_t>(millis());
  {
    RenderLock lock;
    std::string selectedBssid;
    if (state == LIST && selectorIndex >= 0 && selectorIndex < static_cast<int>(history.size())) {
      selectedBssid = history[selectorIndex].bssid;
    }
    if (!recon::mergeApHistory(found, nowMs, history)) historyIncomplete = true;
    sortHistory();
    if (!selectedBssid.empty()) {
      const auto match =
          std::find_if(history.begin(), history.end(),
                       [&selectedBssid](const recon::ApHistoryEntry& entry) { return entry.bssid == selectedBssid; });
      if (match != history.end()) selectorIndex = static_cast<int>(match - history.begin());
    }
    if (selectorIndex >= static_cast<int>(history.size())) {
      selectorIndex = history.empty() ? 0 : static_cast<int>(history.size()) - 1;
    }
    if (state == SCANNING) state = LIST;
    if (state == DETAIL) {
      const auto match = std::find_if(history.begin(), history.end(), [this](const recon::ApHistoryEntry& entry) {
        return entry.bssid == detailEntry.bssid;
      });
      if (match != history.end()) detailEntry = *match;
    }
  }
  scanInProgress = false;
  requestUpdate();
}

void ApHistoryActivity::sortHistory() {
  std::sort(history.begin(), history.end(), [](const recon::ApHistoryEntry& left, const recon::ApHistoryEntry& right) {
    return left.lastSeenMs > right.lastSeenMs;
  });
}

void ApHistoryActivity::saveToCsv() {
  std::vector<recon::ApHistoryEntry> snapshot;
  {
    RenderLock lock;
    snapshot = history;
  }

  Storage.mkdir("/recon", true);
  char filename[48];
  snprintf(filename, sizeof(filename), "/recon/ap_history_%lu.csv", millis());

  String csv;
  csv.reserve(128 + snapshot.size() * 100);
  csv += recon::csvField(tr(STR_AP_HISTORY_CSV_BSSID)).c_str();
  csv += ",";
  csv += recon::csvField(tr(STR_AP_HISTORY_CSV_SSID)).c_str();
  csv += ",";
  csv += recon::csvField(tr(STR_AP_HISTORY_CSV_CHANNEL)).c_str();
  csv += ",";
  csv += recon::csvField(tr(STR_AP_HISTORY_CSV_ENCRYPTION)).c_str();
  csv += ",";
  csv += recon::csvField(tr(STR_AP_HISTORY_CSV_FIRST_SEEN)).c_str();
  csv += ",";
  csv += recon::csvField(tr(STR_AP_HISTORY_CSV_LAST_SEEN)).c_str();
  csv += ",";
  csv += recon::csvField(tr(STR_AP_HISTORY_CSV_TIMES_SEEN)).c_str();
  csv += ",";
  csv += recon::csvField(tr(STR_AP_HISTORY_CSV_RSSI_NOW)).c_str();
  csv += ",";
  csv += recon::csvField(tr(STR_AP_HISTORY_CSV_RSSI_BEST)).c_str();
  csv += "\n";

  for (const recon::ApHistoryEntry& entry : snapshot) {
    csv += recon::csvField(entry.bssid).c_str();
    csv += ",";
    csv += recon::csvField(entry.ssid).c_str();
    csv += ",";
    csv += String(static_cast<unsigned int>(entry.channel));
    csv += ",";
    csv += recon::csvField(encryptionString(static_cast<wifi_auth_mode_t>(entry.encType))).c_str();
    csv += ",";
    csv += String(static_cast<unsigned long>(entry.firstSeenMs));
    csv += ",";
    csv += String(static_cast<unsigned long>(entry.lastSeenMs));
    csv += ",";
    csv += String(static_cast<unsigned long>(entry.timesSeen));
    csv += ",";
    csv += String(entry.rssiNow);
    csv += ",";
    csv += String(entry.rssiBest);
    csv += "\n";
  }

  bannerMsg = Storage.writeFile(filename, csv) ? tr(STR_AP_HISTORY_CSV_SAVED) : tr(STR_AP_HISTORY_CSV_FAILED);
  bannerUntilMs = static_cast<uint32_t>(millis()) + kBannerMs;
  requestUpdate();
}

void ApHistoryActivity::loop() {
  if (scanInProgress) processScanResults();

  if (state == SCANNING) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
    return;
  }

  const uint32_t nowMs = static_cast<uint32_t>(millis());
  if (!scanInProgress && static_cast<uint32_t>(nowMs - lastScanStartedMs) >= RESCAN_INTERVAL_MS) startScan();

  if (state == DETAIL) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      state = LIST;
      requestUpdate();
    }
    return;
  }

  int count = 0;
  {
    RenderLock lock;
    count = static_cast<int>(history.size());
  }
  // X4C input map: the side keys scroll the list as discrete single steps. The
  // bottom Left/Right keys have no other action on this screen, so mirror them
  // onto the list too. All swap-aware; none use ButtonNavigator, which auto-repeats
  // and would jump several rows per press.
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
    if (mappedInput.getHeldTime() >= 500) {
      saveToCsv();
    } else if (count > 0) {
      RenderLock lock;
      if (selectorIndex >= 0 && selectorIndex < static_cast<int>(history.size())) {
        detailEntry = history[selectorIndex];
        state = DETAIL;
      }
      lock.unlock();
      requestUpdate();
    }
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
}

void ApHistoryActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  renderer.clearScreen();

  if (state == SCANNING) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_AP_HISTORY_TITLE),
                   tr(STR_AP_HISTORY_SESSION));
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, tr(STR_AP_HISTORY_SCANNING));
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == DETAIL) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_AP_HISTORY_TITLE));
    int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 8;
    const int leftPad = metrics.contentSidePadding;
    constexpr int lineH = 36;
    auto drawField = [&](const char* label, const char* value) {
      renderer.drawText(SMALL_FONT_ID, leftPad, y, label, true, EpdFontFamily::BOLD);
      renderer.drawText(UI_10_FONT_ID, leftPad, y + 17, value);
      y += lineH;
    };

    char value[96];
    drawField(tr(STR_AP_HISTORY_FIELD_SSID),
              detailEntry.ssid.empty() ? tr(STR_AP_HISTORY_HIDDEN) : detailEntry.ssid.c_str());
    drawField(tr(STR_AP_HISTORY_FIELD_BSSID), detailEntry.bssid.c_str());
    snprintf(value, sizeof(value), tr(STR_AP_HISTORY_CHANNEL_ENC_FORMAT), static_cast<unsigned>(detailEntry.channel),
             encryptionString(static_cast<wifi_auth_mode_t>(detailEntry.encType)));
    drawField(tr(STR_AP_HISTORY_FIELD_CHANNEL_ENC), value);
    snprintf(value, sizeof(value), tr(STR_AP_HISTORY_AGE_FORMAT),
             static_cast<unsigned long>(static_cast<uint32_t>(millis() - detailEntry.firstSeenMs) / 1000));
    drawField(tr(STR_AP_HISTORY_FIELD_FIRST_SEEN), value);
    snprintf(value, sizeof(value), tr(STR_AP_HISTORY_AGE_FORMAT),
             static_cast<unsigned long>(static_cast<uint32_t>(millis() - detailEntry.lastSeenMs) / 1000));
    drawField(tr(STR_AP_HISTORY_FIELD_LAST_SEEN), value);
    snprintf(value, sizeof(value), "%lu", static_cast<unsigned long>(detailEntry.timesSeen));
    drawField(tr(STR_AP_HISTORY_FIELD_TIMES_SEEN), value);
    snprintf(value, sizeof(value), tr(STR_AP_HISTORY_RSSI_FORMAT), static_cast<int>(detailEntry.rssiNow),
             static_cast<int>(detailEntry.rssiBest));
    drawField(tr(STR_AP_HISTORY_FIELD_RSSI), value);
    const char* changes = tr(STR_AP_HISTORY_CHANGES_NONE);
    if (detailEntry.ssidChanged && detailEntry.channelChanged) {
      changes = tr(STR_AP_HISTORY_CHANGES_BOTH);
    } else if (detailEntry.ssidChanged) {
      changes = tr(STR_AP_HISTORY_CHANGES_SSID);
    } else if (detailEntry.channelChanged) {
      changes = tr(STR_AP_HISTORY_CHANGES_CHANNEL);
    }
    drawField(tr(STR_AP_HISTORY_FIELD_CHANGES), changes);
    renderer.drawText(SMALL_FONT_ID, leftPad, y, tr(STR_AP_HISTORY_RSSI_NOTE));

    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  const uint32_t nowMs = static_cast<uint32_t>(millis());
  const bool showBanner = !bannerMsg.empty() && nowMs < bannerUntilMs;
  char subtitle[96];
  if (showBanner) {
    snprintf(subtitle, sizeof(subtitle), "%s", bannerMsg.c_str());
  } else if (historyIncomplete) {
    snprintf(subtitle, sizeof(subtitle), "%s", tr(STR_AP_HISTORY_LIMIT_NOTE));
  } else {
    snprintf(subtitle, sizeof(subtitle), tr(STR_AP_HISTORY_LIST_HEADER), static_cast<unsigned long>(history.size()));
  }
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_AP_HISTORY_TITLE),
                 subtitle);
  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;

  if (history.empty()) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, tr(STR_AP_HISTORY_NO_APS));
  } else {
    recon::drawScrollList(
        renderer, contentTop, contentHeight, static_cast<int>(history.size()), listTop, selectorIndex,
        [this](const int i) {
          return history[i].ssid.empty() ? std::string(tr(STR_AP_HISTORY_HIDDEN)) : history[i].ssid;
        },
        [this](const int i) {
          char line[80];
          const recon::ApHistoryEntry& entry = history[i];
          snprintf(line, sizeof(line), tr(STR_AP_HISTORY_ROW_FORMAT), entry.bssid.c_str(),
                   static_cast<unsigned>(entry.channel), encryptionString(static_cast<wifi_auth_mode_t>(entry.encType)),
                   static_cast<unsigned long>(entry.timesSeen));
          return std::string(line);
        });
  }

  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, tr(STR_AP_HISTORY_HOLD_CSV), labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
