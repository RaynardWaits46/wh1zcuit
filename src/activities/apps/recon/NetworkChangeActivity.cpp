#include "NetworkChangeActivity.h"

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
      return tr(STR_NETWORK_CHANGE_ENC_OPEN);
    case WIFI_AUTH_WEP:
      return tr(STR_NETWORK_CHANGE_ENC_WEP);
    case WIFI_AUTH_WPA_PSK:
      return tr(STR_NETWORK_CHANGE_ENC_WPA);
    case WIFI_AUTH_WPA2_PSK:
      return tr(STR_NETWORK_CHANGE_ENC_WPA2);
    case WIFI_AUTH_WPA_WPA2_PSK:
      return tr(STR_NETWORK_CHANGE_ENC_WPA_WPA2);
    case WIFI_AUTH_WPA3_PSK:
      return tr(STR_NETWORK_CHANGE_ENC_WPA3);
    case WIFI_AUTH_WPA2_WPA3_PSK:
      return tr(STR_NETWORK_CHANGE_ENC_WPA2_WPA3);
    default:
      return tr(STR_NETWORK_CHANGE_ENC_OTHER);
  }
}

const char* displaySsid(const recon::NetworkRecord& record) {
  return record.ssid.empty() ? tr(STR_NETWORK_CHANGE_HIDDEN) : record.ssid.c_str();
}

const char* changeKind(recon::NetworkChangeEntry::Kind kind) {
  switch (kind) {
    case recon::NetworkChangeEntry::Kind::New:
      return tr(STR_NETWORK_CHANGE_TAG_NEW);
    case recon::NetworkChangeEntry::Kind::Gone:
      return tr(STR_NETWORK_CHANGE_TAG_GONE);
    case recon::NetworkChangeEntry::Kind::Changed:
      return tr(STR_NETWORK_CHANGE_TAG_CHANGED);
  }
  return "";
}

const recon::NetworkRecord& visibleRecord(const recon::NetworkChangeEntry& entry) {
  return entry.kind == recon::NetworkChangeEntry::Kind::Gone ? entry.before : entry.current;
}

std::string changeSummary(const recon::NetworkChangeEntry& entry) {
  std::string summary;
  if (entry.ssidChanged) summary += tr(STR_NETWORK_CHANGE_SSID_CHANGED);
  if (entry.channelChanged) {
    if (!summary.empty()) summary += ", ";
    summary += tr(STR_NETWORK_CHANGE_CHANNEL_CHANGED);
  }
  if (entry.encChanged) {
    if (!summary.empty()) summary += ", ";
    summary += tr(STR_NETWORK_CHANGE_ENC_CHANGED);
    if (entry.encDowngraded) summary += " (" + std::string(tr(STR_NETWORK_CHANGE_ENC_DOWNGRADE)) + ")";
  }
  return summary;
}
}  // namespace

void NetworkChangeActivity::onEnter() {
  Activity::onEnter();
  state = SCANNING;
  baseline.clear();
  current.clear();
  diff = {};
  selectorIndex = 0;
  listTop = 0;
  baselineLoaded = false;
  baselineInvalid = false;
  scanInProgress = false;
  scanFailed = false;
  scanHasResults = false;
  scanLimitHit = false;
  bannerMsg.clear();
  bannerUntilMs = 0;
  loadBaseline();
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  startScan();
  requestUpdate();
}

void NetworkChangeActivity::onExit() {
  Activity::onExit();
  WiFi.scanDelete();
  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_OFF);
  scanInProgress = false;
}

void NetworkChangeActivity::loadBaseline() {
  if (!Storage.exists(BASELINE_PATH)) return;
  std::string contents;
  if (!Storage.readFileToString("NETCHANGE", BASELINE_PATH, 16384, contents) ||
      !recon::parseNetworkRecords(contents, baseline)) {
    baseline.clear();
    baselineInvalid = true;
    return;
  }
  baselineLoaded = true;
}

void NetworkChangeActivity::startScan() {
  {
    RenderLock lock;
    scanLimitHit = false;
  }
  WiFi.scanDelete();
  lastScanStartedMs = static_cast<uint32_t>(millis());
  WiFi.scanNetworks(true);  // async
  {
    RenderLock lock;
    scanInProgress = true;
    state = SCANNING;
  }
  requestUpdate();
}

void NetworkChangeActivity::processScanResults() {
  const int16_t result = WiFi.scanComplete();
  if (result == WIFI_SCAN_RUNNING) return;
  if (result == WIFI_SCAN_FAILED) {
    WiFi.scanDelete();
    {
      RenderLock lock;
      scanInProgress = false;
      scanFailed = true;
      state = baselineLoaded ? LIST : NO_BASELINE;
    }
    requestUpdate();
    return;
  }

  std::vector<recon::NetworkRecord> found;
  bool limitHit = false;
  if (result > 0) {
    found.reserve(std::min<int>(result, static_cast<int>(recon::MAX_NETWORK_CHANGE_APS)));
    for (int i = 0; i < result; ++i) {
      if (found.size() == recon::MAX_NETWORK_CHANGE_APS) {
        limitHit = true;
        break;
      }
      recon::NetworkRecord record;
      record.ssid = WiFi.SSID(i).c_str();
      record.channel = static_cast<uint8_t>(WiFi.channel(i));
      record.encType = static_cast<uint8_t>(WiFi.encryptionType(i));
      char bssid[18];
      recon::macToString(WiFi.BSSID(i), bssid, sizeof(bssid));
      record.bssid = bssid;
      found.push_back(std::move(record));
    }
  }
  WiFi.scanDelete();

  {
    RenderLock lock;
    scanLimitHit = limitHit;
    scanFailed = false;
    scanHasResults = true;
    current.swap(found);
    rebuildDiff();
    selectorIndex = diff.entries.empty() ? 0 : std::min(selectorIndex, static_cast<int>(diff.entries.size()) - 1);
    state = baselineLoaded ? LIST : NO_BASELINE;
    scanInProgress = false;
  }
  requestUpdate();
}

void NetworkChangeActivity::rebuildDiff() { diff = recon::diffAgainstBaseline(baseline, current); }

void NetworkChangeActivity::setBaseline() {
  std::vector<recon::NetworkRecord> snapshot;
  bool canSave = false;
  {
    RenderLock lock;
    canSave = scanHasResults;
    if (canSave) {
      snapshot = current;
    } else {
      bannerMsg = tr(STR_NETWORK_CHANGE_SCAN_BEFORE_BASELINE);
      bannerUntilMs = static_cast<uint32_t>(millis()) + kBannerMs;
    }
  }
  if (!canSave) {
    requestUpdate();
    return;
  }
  Storage.mkdir("/recon", true);
  const std::string serialized = recon::serializeNetworkRecords(snapshot);
  const String contents(serialized.c_str());
  if (!Storage.writeFile(BASELINE_PATH, contents)) {
    {
      RenderLock lock;
      bannerMsg = tr(STR_NETWORK_CHANGE_BASELINE_FAILED);
      bannerUntilMs = static_cast<uint32_t>(millis()) + kBannerMs;
    }
    requestUpdate();
    return;
  }
  {
    RenderLock lock;
    baseline.swap(snapshot);
    baselineLoaded = true;
    baselineInvalid = false;
    selectorIndex = 0;
    listTop = 0;
    rebuildDiff();
    state = LIST;
  }
  {
    RenderLock lock;
    bannerMsg = tr(STR_NETWORK_CHANGE_BASELINE_SAVED);
    bannerUntilMs = static_cast<uint32_t>(millis()) + kBannerMs;
  }
  requestUpdate();
}

void NetworkChangeActivity::saveToCsv() {
  recon::NetworkDiff snapshot;
  {
    RenderLock lock;
    snapshot = diff;
  }
  Storage.mkdir("/recon", true);
  char filename[48];
  snprintf(filename, sizeof(filename), "/recon/netchange_%lu.csv", millis());

  String csv;
  csv.reserve(128 + snapshot.entries.size() * 160);
  const char* headers[] = {tr(STR_NETWORK_CHANGE_CSV_TYPE),
                           tr(STR_NETWORK_CHANGE_CSV_BSSID),
                           tr(STR_NETWORK_CHANGE_CSV_BEFORE_SSID),
                           tr(STR_NETWORK_CHANGE_CSV_BEFORE_CHANNEL),
                           tr(STR_NETWORK_CHANGE_CSV_BEFORE_ENCRYPTION),
                           tr(STR_NETWORK_CHANGE_CSV_CURRENT_SSID),
                           tr(STR_NETWORK_CHANGE_CSV_CURRENT_CHANNEL),
                           tr(STR_NETWORK_CHANGE_CSV_CURRENT_ENCRYPTION),
                           tr(STR_NETWORK_CHANGE_CSV_SSID_CHANGED),
                           tr(STR_NETWORK_CHANGE_CSV_CHANNEL_CHANGED),
                           tr(STR_NETWORK_CHANGE_CSV_ENC_CHANGED),
                           tr(STR_NETWORK_CHANGE_CSV_ENC_DOWNGRADED)};
  for (std::size_t i = 0; i < sizeof(headers) / sizeof(headers[0]); ++i) {
    if (i) csv += ",";
    csv += recon::csvField(headers[i]).c_str();
  }
  csv += "\n";
  for (const recon::NetworkChangeEntry& entry : snapshot.entries) {
    const recon::NetworkRecord& record = visibleRecord(entry);
    const bool hasBefore = entry.kind != recon::NetworkChangeEntry::Kind::New;
    const bool hasCurrent = entry.kind != recon::NetworkChangeEntry::Kind::Gone;
    csv += recon::csvField(changeKind(entry.kind)).c_str();
    csv += ",";
    csv += recon::csvField(record.bssid).c_str();
    csv += ",";
    csv += hasBefore ? recon::csvField(entry.before.ssid).c_str() : "";
    csv += ",";
    if (hasBefore) csv += String(static_cast<unsigned int>(entry.before.channel));
    csv += ",";
    if (hasBefore) {
      csv += recon::csvField(encryptionString(static_cast<wifi_auth_mode_t>(entry.before.encType))).c_str();
    }
    csv += ",";
    csv += hasCurrent ? recon::csvField(entry.current.ssid).c_str() : "";
    csv += ",";
    if (hasCurrent) csv += String(static_cast<unsigned int>(entry.current.channel));
    csv += ",";
    if (hasCurrent) {
      csv += recon::csvField(encryptionString(static_cast<wifi_auth_mode_t>(entry.current.encType))).c_str();
    }
    csv += entry.ssidChanged ? ",1" : ",0";
    csv += entry.channelChanged ? ",1" : ",0";
    csv += entry.encChanged ? ",1" : ",0";
    csv += entry.encDowngraded ? ",1\n" : ",0\n";
  }
  const bool saved = Storage.writeFile(filename, csv);
  {
    RenderLock lock;
    bannerMsg = saved ? tr(STR_NETWORK_CHANGE_CSV_SAVED) : tr(STR_NETWORK_CHANGE_CSV_FAILED);
    bannerUntilMs = static_cast<uint32_t>(millis()) + kBannerMs;
  }
  requestUpdate();
}

void NetworkChangeActivity::loop() {
  if (scanInProgress) processScanResults();
  State currentState;
  int count;
  {
    RenderLock lock;
    currentState = state;
    count = static_cast<int>(diff.entries.size());
  }
  if (currentState == SCANNING) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
    return;
  }

  if (currentState == DETAIL) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      RenderLock lock;
      state = LIST;
      lock.unlock();
      requestUpdate();
    }
    return;
  }

  const bool swap = mappedInput.isNavDirectionSwapped();
  const auto scrollNext = swap ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
  const auto scrollPrev = swap ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
  const auto baselineButton = swap ? MappedInputManager::Button::Right : MappedInputManager::Button::Left;
  const auto rescanButton = swap ? MappedInputManager::Button::Left : MappedInputManager::Button::Right;

  if (count > 0 && mappedInput.wasReleased(scrollNext)) {
    RenderLock lock;
    selectorIndex = ButtonNavigator::nextIndex(selectorIndex, count);
    lock.unlock();
    requestUpdate();
  }
  if (count > 0 && mappedInput.wasReleased(scrollPrev)) {
    RenderLock lock;
    selectorIndex = ButtonNavigator::previousIndex(selectorIndex, count);
    lock.unlock();
    requestUpdate();
  }
  if (mappedInput.wasReleased(rescanButton)) {
    startScan();
    return;
  }
  if (mappedInput.wasReleased(baselineButton)) {
    setBaseline();
    return;
  }
  if (currentState == NO_BASELINE && mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    setBaseline();
    return;
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    if (mappedInput.getHeldTime() >= 500) {
      saveToCsv();
    } else if (count > 0) {
      RenderLock lock;
      if (selectorIndex >= 0 && selectorIndex < static_cast<int>(diff.entries.size())) {
        detailEntry = diff.entries[selectorIndex];
        state = DETAIL;
      }
      lock.unlock();
      requestUpdate();
    }
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
  if (!scanInProgress && static_cast<uint32_t>(millis() - lastScanStartedMs) >= RESCAN_INTERVAL_MS) startScan();
}

void NetworkChangeActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  renderer.clearScreen();

  if (state == SCANNING) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_NETWORK_CHANGE_TITLE),
                   tr(STR_NETWORK_CHANGE_SCANNING));
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, tr(STR_NETWORK_CHANGE_SCANNING));
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == DETAIL) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight},
                   tr(STR_NETWORK_CHANGE_TITLE));
    const int left = metrics.contentSidePadding;
    int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 8;
    constexpr int lineHeight = 45;
    auto field = [&](const char* label, const std::string& value) {
      renderer.drawText(SMALL_FONT_ID, left, y, label, true, EpdFontFamily::BOLD);
      renderer.drawText(UI_10_FONT_ID, left, y + 18, value.c_str());
      y += lineHeight;
    };
    const recon::NetworkRecord& record = visibleRecord(detailEntry);
    field(tr(STR_NETWORK_CHANGE_DETAIL_TYPE), changeKind(detailEntry.kind));
    field(tr(STR_NETWORK_CHANGE_DETAIL_SSID), displaySsid(record));
    field(tr(STR_NETWORK_CHANGE_DETAIL_BSSID), record.bssid);
    char value[96];
    snprintf(value, sizeof(value), tr(STR_NETWORK_CHANGE_CHANNEL_ENC_FORMAT), static_cast<unsigned>(record.channel),
             encryptionString(static_cast<wifi_auth_mode_t>(record.encType)));
    field(tr(STR_NETWORK_CHANGE_DETAIL_CHANNEL_ENC), value);
    if (detailEntry.kind == recon::NetworkChangeEntry::Kind::Changed) {
      snprintf(value, sizeof(value), tr(STR_NETWORK_CHANGE_BEFORE_FORMAT), displaySsid(detailEntry.before),
               static_cast<unsigned>(detailEntry.before.channel),
               encryptionString(static_cast<wifi_auth_mode_t>(detailEntry.before.encType)));
      field(tr(STR_NETWORK_CHANGE_DETAIL_BEFORE), value);
      snprintf(value, sizeof(value), tr(STR_NETWORK_CHANGE_BEFORE_FORMAT), displaySsid(detailEntry.current),
               static_cast<unsigned>(detailEntry.current.channel),
               encryptionString(static_cast<wifi_auth_mode_t>(detailEntry.current.encType)));
      field(tr(STR_NETWORK_CHANGE_DETAIL_AFTER), value);
      field(tr(STR_NETWORK_CHANGE_DETAIL_FIELDS), changeSummary(detailEntry));
    }
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  const uint32_t nowMs = static_cast<uint32_t>(millis());
  char subtitle[96];
  if (scanFailed) {
    snprintf(subtitle, sizeof(subtitle), "%s", tr(STR_NETWORK_CHANGE_SCAN_FAILED));
  } else if (!bannerMsg.empty() && nowMs < bannerUntilMs) {
    snprintf(subtitle, sizeof(subtitle), "%s", bannerMsg.c_str());
  } else if (scanLimitHit || current.size() >= recon::MAX_NETWORK_CHANGE_APS ||
             baseline.size() >= recon::MAX_NETWORK_CHANGE_APS) {
    snprintf(subtitle, sizeof(subtitle), tr(STR_NETWORK_CHANGE_LIMIT_NOTE), static_cast<unsigned>(diff.newCount),
             static_cast<unsigned>(diff.goneCount), static_cast<unsigned>(diff.changedCount));
  } else if (!baselineLoaded) {
    snprintf(subtitle, sizeof(subtitle), "%s", tr(STR_NETWORK_CHANGE_NO_BASELINE));
  } else {
    snprintf(subtitle, sizeof(subtitle), tr(STR_NETWORK_CHANGE_COUNTS_FORMAT), static_cast<unsigned>(diff.newCount),
             static_cast<unsigned>(diff.goneCount), static_cast<unsigned>(diff.changedCount));
  }
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_NETWORK_CHANGE_TITLE),
                 subtitle);
  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;

  if (state == NO_BASELINE) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2 - 18, tr(STR_NETWORK_CHANGE_NO_BASELINE));
    renderer.drawCenteredText(SMALL_FONT_ID, pageHeight / 2 + 20,
                              scanFailed && !scanHasResults ? tr(STR_NETWORK_CHANGE_SCAN_BEFORE_BASELINE)
                              : baselineInvalid             ? tr(STR_NETWORK_CHANGE_BASELINE_INVALID)
                                                            : tr(STR_NETWORK_CHANGE_BASELINE_HINT));
  } else if (scanFailed && !scanHasResults) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, tr(STR_NETWORK_CHANGE_SCAN_FAILED));
  } else if (diff.entries.empty()) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, tr(STR_NETWORK_CHANGE_NO_CHANGES));
  } else {
    recon::drawScrollList(
        renderer, contentTop, contentHeight, static_cast<int>(diff.entries.size()), listTop, selectorIndex,
        [this](int index) {
          const recon::NetworkChangeEntry& entry = diff.entries[index];
          return std::string(changeKind(entry.kind)) + " " + displaySsid(visibleRecord(entry));
        },
        [this](int index) {
          const recon::NetworkChangeEntry& entry = diff.entries[index];
          const recon::NetworkRecord& record = visibleRecord(entry);
          char line[112];
          if (entry.kind == recon::NetworkChangeEntry::Kind::Changed) {
            snprintf(line, sizeof(line), "%s  Ch%u  %s  %s", record.bssid.c_str(),
                     static_cast<unsigned>(record.channel),
                     encryptionString(static_cast<wifi_auth_mode_t>(record.encType)), changeSummary(entry).c_str());
          } else {
            snprintf(line, sizeof(line), "%s  Ch%u  %s", record.bssid.c_str(), static_cast<unsigned>(record.channel),
                     encryptionString(static_cast<wifi_auth_mode_t>(record.encType)));
          }
          return std::string(line);
        });
  }
  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), tr(STR_NETWORK_CHANGE_BASELINE_ACTION),
                                            tr(STR_NETWORK_CHANGE_RESCAN_ACTION));
  GUI.drawButtonHints(renderer, labels.btn1, tr(STR_NETWORK_CHANGE_HOLD_CSV), labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
