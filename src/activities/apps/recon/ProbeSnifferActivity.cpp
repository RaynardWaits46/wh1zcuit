#include "ProbeSnifferActivity.h"

#include <EpdFontFamily.h>
#include <HalStorage.h>
#include <I18n.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>

#include "MappedInputManager.h"
#include "ProbeFrame.h"
#include "ReconCsv.h"
#include "ReconHelpers.h"
#include "ReconListView.h"
#include "ReconPromiscuous.h"
#include "components/UITheme.h"
#include "fontIds.h"

namespace {
constexpr unsigned long kBannerMs = 4000;  // how long the CSV-result banner stays up

}  // namespace

// ---- RX callback (WiFi task) ----

void ProbeSnifferActivity::onFrame(const uint8_t* payload, uint16_t len, int rssi) {
  recon::ProbeRequest pr;
  if (!recon::parseProbeRequest(payload, len, pr)) return;

  pending.push([&](ProbeRecord& rec) {
    memcpy(rec.mac, pr.srcMac, 6);
    memcpy(rec.ssid, pr.ssid, sizeof(rec.ssid));
    rec.rssi = static_cast<int8_t>(rssi);
    rec.channel = currentChannel;
  });
}

// ---- lifecycle ----

void ProbeSnifferActivity::onEnter() {
  Activity::onEnter();
  state = SNIFFING_VIEW;
  entries.clear();
  entries.reserve(MAX_ENTRIES);
  selectorIndex = 0;
  detailIndex = 0;
  listTop = 0;
  pending.reset();
  currentChannel = 1;
  bannerMsg.clear();
  bannerUntil = 0;
  lastUpdateTime = millis();
  lastHopTime = millis();
  startSniffing();
  requestUpdate();
}

void ProbeSnifferActivity::onExit() {
  Activity::onExit();
  stopSniffing();
}

ProbeSnifferActivity::~ProbeSnifferActivity() { recon::stopPromiscuousIfActive(this); }

// ---- promiscuous sniffing ----

void ProbeSnifferActivity::startSniffing() {
  currentChannel = 1;
  recon::startPromiscuous(this, currentChannel);
  sniffing = true;
  lastHopTime = millis();
  lastUpdateTime = millis();
}

void ProbeSnifferActivity::stopSniffing() {
  recon::stopPromiscuous();
  sniffing = false;
}

// Drain the callback's pending buffer (short spinlock, no heap) then aggregate
// per (MAC, SSID) into the render-shared `entries` under the render lock.
void ProbeSnifferActivity::drainPending() {
  ProbeRecord batch[PENDING_MAX];
  const int n = pending.drain(batch);
  if (n == 0) return;

  RenderLock lock;
  for (int i = 0; i < n; i++) {
    const ProbeRecord& r = batch[i];
    bool merged = false;
    for (auto& e : entries) {
      // cppcheck-suppress useStlAlgorithm
      if (memcmp(e.mac, r.mac, 6) == 0 && e.ssid == r.ssid) {
        e.count++;
        e.rssi = r.rssi;
        e.channel = r.channel;
        e.lastSeen = millis();
        merged = true;
        break;
      }
    }
    if (!merged && static_cast<int>(entries.size()) < MAX_ENTRIES) {
      ProbeEntry e;
      memcpy(e.mac, r.mac, 6);
      e.ssid = r.ssid;
      e.rssi = r.rssi;
      e.channel = r.channel;
      e.count = 1;
      e.lastSeen = millis();
      entries.push_back(std::move(e));
    }
  }
}

// ---- loop ----

void ProbeSnifferActivity::loop() {
  if (state == DETAIL) {
    // Fall back to the list if the detailed entry went out of range (owns the
    // state transition here, not in render()).
    if (detailIndex >= static_cast<int>(entries.size()) || mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      state = SNIFFING_VIEW;
      requestUpdate();
    }
    return;
  }

  const unsigned long now = millis();
  drainPending();

  if (sniffing && now - lastHopTime >= HOP_INTERVAL_MS) {
    lastHopTime = now;
    recon::hopToNextChannel(currentChannel);
  }

  if (now - lastUpdateTime >= UPDATE_INTERVAL_MS) {
    lastUpdateTime = now;
    {
      RenderLock lock;
      std::sort(entries.begin(), entries.end(),
                [](const ProbeEntry& a, const ProbeEntry& b) { return a.lastSeen > b.lastSeen; });
      if (selectorIndex >= static_cast<int>(entries.size())) {
        selectorIndex = entries.empty() ? 0 : static_cast<int>(entries.size()) - 1;
      }
    }
    requestUpdate();
  }

  const int count = static_cast<int>(entries.size());
  buttonNavigator.onNext([this, count] {
    if (count > 0) {
      selectorIndex = ButtonNavigator::nextIndex(selectorIndex, count);
      bannerMsg.clear();  // clear the CSV banner once the user moves on
      bannerUntil = 0;
      requestUpdate();
    }
  });
  buttonNavigator.onPrevious([this, count] {
    if (count > 0) {
      selectorIndex = ButtonNavigator::previousIndex(selectorIndex, count);
      bannerMsg.clear();
      bannerUntil = 0;
      requestUpdate();
    }
  });

  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    if (mappedInput.getHeldTime() >= 500) {
      saveToCsv();
    } else if (!entries.empty()) {
      detailIndex = selectorIndex;
      state = DETAIL;
    }
    requestUpdate();
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
}

// ---- CSV export ----

void ProbeSnifferActivity::saveToCsv() {
  std::vector<ProbeEntry> snapshot;
  {
    RenderLock lock;
    snapshot = entries;
  }
  Storage.mkdir("/recon", true);
  char filename[48];
  snprintf(filename, sizeof(filename), "/recon/probes_%lu.csv", millis());

  String csv = "MAC,SSID,RSSI,Channel,Count\n";
  csv.reserve(32 + snapshot.size() * 48);  // avoid repeated String reallocation
  for (const auto& e : snapshot) {
    char mac[18];
    recon::macToString(e.mac, mac, sizeof(mac));
    csv += String(mac) + "," + recon::csvField(e.ssid).c_str() + "," + String(e.rssi) + "," + String(e.channel) + "," +
           String(e.count) + "\n";
  }
  bannerMsg = Storage.writeFile(filename, csv) ? "Saved to /recon" : "CSV save failed";
  bannerUntil = millis() + kBannerMs;
  requestUpdate();
}

// ---- render ----

void ProbeSnifferActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();

  renderer.clearScreen();

  if (state == DETAIL && detailIndex < static_cast<int>(entries.size())) {
    const ProbeEntry& e = entries[detailIndex];
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Probe Detail");
    const int leftPad = metrics.contentSidePadding;
    int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 20;
    constexpr int lineH = 42;

    renderer.drawText(SMALL_FONT_ID, leftPad, y, "MAC", true, EpdFontFamily::BOLD);
    char mac[18];
    recon::macToString(e.mac, mac, sizeof(mac));
    renderer.drawText(UI_10_FONT_ID, leftPad, y + 20, mac);
    y += lineH;
    renderer.drawText(SMALL_FONT_ID, leftPad, y, "SSID", true, EpdFontFamily::BOLD);
    renderer.drawText(UI_10_FONT_ID, leftPad, y + 20, e.ssid.empty() ? "(broadcast)" : e.ssid.c_str());
    y += lineH;
    renderer.drawText(SMALL_FONT_ID, leftPad, y, "RSSI", true, EpdFontFamily::BOLD);
    renderer.drawText(UI_10_FONT_ID, leftPad, y + 20, (std::to_string(e.rssi) + " dBm").c_str());
    y += lineH;
    renderer.drawText(SMALL_FONT_ID, leftPad, y, "Channel", true, EpdFontFamily::BOLD);
    renderer.drawText(UI_10_FONT_ID, leftPad, y + 20, std::to_string(e.channel).c_str());
    y += lineH;
    renderer.drawText(SMALL_FONT_ID, leftPad, y, "Count", true, EpdFontFamily::BOLD);
    renderer.drawText(UI_10_FONT_ID, leftPad, y + 20, std::to_string(e.count).c_str());
    y += lineH;
    renderer.drawText(SMALL_FONT_ID, leftPad, y, "Last seen", true, EpdFontFamily::BOLD);
    renderer.drawText(UI_10_FONT_ID, leftPad, y + 20,
                      (std::to_string((millis() - e.lastSeen) / 1000UL) + "s ago").c_str());

    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }
  // SNIFFING_VIEW (also the fallthrough when a stale DETAIL index is pending the
  // loop's state reset; loop() owns the transition, render() never writes state).
  const bool showBanner = !bannerMsg.empty() && millis() < bannerUntil;
  const std::string subtitle = showBanner ? bannerMsg : (std::to_string(entries.size()) + " probes");
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Probe Sniffer",
                 subtitle.c_str());
  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;

  if (entries.empty()) {
    renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2, "Scanning...");
  } else {
    recon::drawScrollList(
        renderer, contentTop, contentHeight, static_cast<int>(entries.size()), listTop, selectorIndex,
        [this](int i) { return entries[i].ssid.empty() ? std::string("(broadcast)") : entries[i].ssid; },
        [this](int i) {
          const ProbeEntry& e = entries[i];
          char buf[56];
          char mac[18];
          recon::macToString(e.mac, mac, sizeof(mac));
          snprintf(buf, sizeof(buf), "%s  %d dBm  Ch%u  %lux", mac, e.rssi, static_cast<unsigned>(e.channel),
                   static_cast<unsigned long>(e.count));
          return std::string(buf);
        });
  }

  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, "Hold: CSV", labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
