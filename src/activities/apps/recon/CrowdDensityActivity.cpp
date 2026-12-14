#include "CrowdDensityActivity.h"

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
#include "components/UITheme.h"
#include "fontIds.h"

namespace {
constexpr uint32_t kBannerMs = 4000;
}

CrowdDensityActivity::~CrowdDensityActivity() { recon::stopPromiscuousIfActive(this); }

void CrowdDensityActivity::onFrame(const uint8_t* payload, uint16_t len, int) {
  recon::ProbeRequest request;
  if (!recon::parseProbeRequest(payload, len, request)) return;

  const uint32_t seenAtMs = static_cast<uint32_t>(millis());
  const bool queued = pending.push([&](ProbeRecord& record) {
    memcpy(record.mac, request.srcMac, sizeof(record.mac));
    record.seenAtMs = seenAtMs;
  });
  if (!queued) pendingOverflow.store(true, std::memory_order_relaxed);
}

void CrowdDensityActivity::onEnter() {
  Activity::onEnter();
  state = State::Ready;
  captureActive = false;
  autoHop = true;
  currentChannel = 1;
  pending.reset();
  pendingOverflow.store(false, std::memory_order_relaxed);
  trackedDeviceCount = 0;
  trackingIncomplete = false;
  incompleteAtMs = 0;
  selectorIndex = 0;
  listTop = 0;
  bannerMsg.clear();
  bannerUntilMs = 0;
  {
    RenderLock lock;
    estimate = {};
  }
  requestUpdate();
}

void CrowdDensityActivity::startCapture() {
  const uint32_t nowMs = static_cast<uint32_t>(millis());
  captureStartedAtMs = nowMs;
  lastHopMs = nowMs;
  lastDisplayMs = nowMs;
  recon::startPromiscuous(this, currentChannel);
  captureActive = true;
  state = State::Capturing;
  requestUpdate();
}

void CrowdDensityActivity::stopCapture() {
  if (!captureActive) return;
  recon::stopPromiscuous();
  captureActive = false;
  state = State::Ready;
}

void CrowdDensityActivity::onExit() {
  Activity::onExit();
  stopCapture();
}

void CrowdDensityActivity::drainPending() {
  ProbeRecord batch[PENDING_CAPACITY];
  const int count = pending.drain(batch);
  if (count == 0) return;
  RenderLock lock;
  for (int i = 0; i < count; i++) rememberProbe(batch[i]);
}

void CrowdDensityActivity::rememberProbe(const ProbeRecord& record) {
  for (std::size_t i = 0; i < trackedDeviceCount; i++) {
    if (memcmp(trackedDevices[i].mac, record.mac, sizeof(record.mac)) == 0) {
      trackedDevices[i].lastSeenMs = record.seenAtMs;
      return;
    }
  }

  for (std::size_t i = 0; i < trackedDeviceCount; i++) {
    if (static_cast<uint32_t>(record.seenAtMs - trackedDevices[i].lastSeenMs) >= WINDOW_MS) {
      memcpy(trackedDevices[i].mac, record.mac, sizeof(record.mac));
      trackedDevices[i].lastSeenMs = record.seenAtMs;
      return;
    }
  }

  if (trackedDeviceCount < MAX_TRACKED_DEVICES) {
    memcpy(trackedDevices[trackedDeviceCount].mac, record.mac, sizeof(record.mac));
    trackedDevices[trackedDeviceCount].lastSeenMs = record.seenAtMs;
    trackedDeviceCount++;
    return;
  }

  trackingIncomplete = true;
  incompleteAtMs = record.seenAtMs;
}

void CrowdDensityActivity::pruneExpiredDevices(const uint32_t nowMs) {
  std::size_t activeCount = 0;
  for (std::size_t i = 0; i < trackedDeviceCount; i++) {
    if (static_cast<uint32_t>(nowMs - trackedDevices[i].lastSeenMs) >= WINDOW_MS) continue;
    if (activeCount != i) trackedDevices[activeCount] = trackedDevices[i];
    activeCount++;
  }
  trackedDeviceCount = activeCount;
}

void CrowdDensityActivity::updateEstimate(const uint32_t nowMs) {
  if (trackingIncomplete && static_cast<uint32_t>(nowMs - incompleteAtMs) >= WINDOW_MS) trackingIncomplete = false;
  RenderLock lock;
  pruneExpiredDevices(nowMs);
  const recon::CrowdDensityEstimate next =
      recon::estimateCrowdDensity(trackedDevices, trackedDeviceCount, nowMs, WINDOW_MS, trackingIncomplete);
  estimate = next;
}

void CrowdDensityActivity::loop() {
  if (state == State::Ready) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) startCapture();
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
    return;
  }

  const uint32_t nowMs = static_cast<uint32_t>(millis());
  drainPending();
  if (pendingOverflow.exchange(false, std::memory_order_relaxed)) {
    trackingIncomplete = true;
    incompleteAtMs = nowMs;
  }

  if (autoHop && nowMs - lastHopMs >= HOP_INTERVAL_MS) {
    lastHopMs = nowMs;
    recon::hopToNextChannel(currentChannel);
  }

  if (nowMs - lastDisplayMs >= DISPLAY_INTERVAL_MS) {
    updateEstimate(nowMs);
    lastDisplayMs = nowMs;
    if (selectorIndex >= static_cast<int>(trackedDeviceCount)) {
      selectorIndex = trackedDeviceCount == 0 ? 0 : static_cast<int>(trackedDeviceCount) - 1;
    }
    requestUpdate();
  }

  const int deviceCount = static_cast<int>(trackedDeviceCount);
  buttonNavigator.onNext([this, deviceCount] {
    if (deviceCount > 0) {
      selectorIndex = ButtonNavigator::nextIndex(selectorIndex, deviceCount);
      requestUpdate();
    }
  });
  buttonNavigator.onPrevious([this, deviceCount] {
    if (deviceCount > 0) {
      selectorIndex = ButtonNavigator::previousIndex(selectorIndex, deviceCount);
      requestUpdate();
    }
  });

  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    if (mappedInput.getHeldTime() >= 500) {
      saveToCsv();
    } else {
      autoHop = !autoHop;
      requestUpdate();
    }
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
}

void CrowdDensityActivity::saveToCsv() {
  std::vector<recon::CrowdDeviceRecord> snapshot;
  snapshot.reserve(trackedDeviceCount);
  {
    RenderLock lock;
    snapshot.insert(snapshot.end(), trackedDevices, trackedDevices + trackedDeviceCount);
  }

  Storage.mkdir("/recon", true);
  char filename[56];
  snprintf(filename, sizeof(filename), "/recon/crowd_density_%lu.csv", millis());

  String csv;
  csv.reserve(96 + snapshot.size() * 32);
  const std::string macHeader = recon::csvField(tr(STR_CROWD_CSV_MAC));
  const std::string lastSeenHeader = recon::csvField(tr(STR_CROWD_CSV_LAST_SEEN));
  csv += macHeader.c_str();
  csv += ",";
  csv += lastSeenHeader.c_str();
  csv += "\n";
  const uint32_t nowMs = static_cast<uint32_t>(millis());
  for (const recon::CrowdDeviceRecord& device : snapshot) {
    char mac[18];
    recon::macToString(device.mac, mac, sizeof(mac));
    const std::string escapedMac = recon::csvField(mac);
    csv += escapedMac.c_str();
    csv += ",";
    csv += String(static_cast<unsigned long>(static_cast<uint32_t>(nowMs - device.lastSeenMs) / 1000));
    csv += "\n";
  }

  bannerMsg = Storage.writeFile(filename, csv) ? tr(STR_CROWD_CSV_SAVED) : tr(STR_CROWD_CSV_FAILED);
  bannerUntilMs = static_cast<uint32_t>(millis()) + kBannerMs;
  requestUpdate();
}

void CrowdDensityActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  renderer.clearScreen();

  if (state == State::Ready) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_CROWD_DENSITY));
    const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
    const int centerY = contentTop + (pageHeight - contentTop - metrics.buttonHintsHeight) / 2;
    renderer.drawCenteredText(UI_10_FONT_ID, centerY - 36, tr(STR_CROWD_INTRO));
    renderer.drawCenteredText(UI_10_FONT_ID, centerY - 10, tr(STR_CROWD_RANDOMIZATION_NOTE));
    renderer.drawCenteredText(UI_10_FONT_ID, centerY + 16, tr(STR_CROWD_NO_PROBES_NOTE));
    renderer.drawCenteredText(SMALL_FONT_ID, centerY + 52, tr(STR_CROWD_START_HINT));
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), tr(STR_CROWD_START), "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  const uint32_t nowMs = static_cast<uint32_t>(millis());
  const bool showBanner = !bannerMsg.empty() && nowMs < bannerUntilMs;
  const std::string subtitle = showBanner ? bannerMsg : tr(STR_CROWD_WINDOW_HEADER);
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_CROWD_DENSITY),
                 subtitle.c_str());

  char countText[16];
  snprintf(countText, sizeof(countText), "%u%s", static_cast<unsigned>(estimate.probingDeviceCount),
           estimate.incomplete ? "+" : "");
  int y = metrics.topPadding + metrics.headerHeight + 8;
  renderer.drawCenteredText(UI_12_FONT_ID, y, countText, true, EpdFontFamily::BOLD);
  y += renderer.getTextHeight(UI_12_FONT_ID) + 2;
  renderer.drawCenteredText(UI_10_FONT_ID, y, tr(STR_CROWD_PROBING_DEVICES_UPPER_BOUND));
  y += renderer.getTextHeight(UI_10_FONT_ID) + 4;

  const uint32_t elapsedMs = nowMs - captureStartedAtMs;
  char windowStatus[48];
  if (elapsedMs < WINDOW_MS) {
    snprintf(windowStatus, sizeof(windowStatus), tr(STR_CROWD_WARMUP_FORMAT),
             static_cast<unsigned long>(elapsedMs / 1000));
  } else {
    snprintf(windowStatus, sizeof(windowStatus), "%s", tr(STR_CROWD_WINDOW_READY));
  }
  renderer.drawCenteredText(SMALL_FONT_ID, y, windowStatus);
  y += renderer.getTextHeight(SMALL_FONT_ID) + 3;
  renderer.drawCenteredText(SMALL_FONT_ID, y, tr(STR_CROWD_RANDOMIZATION_NOTE));
  y += renderer.getTextHeight(SMALL_FONT_ID) + 2;
  renderer.drawCenteredText(SMALL_FONT_ID, y,
                            estimate.incomplete ? tr(STR_CROWD_INCOMPLETE_NOTE) : tr(STR_CROWD_NO_PROBES_NOTE));
  y += renderer.getTextHeight(SMALL_FONT_ID) + metrics.verticalSpacing;
  const int contentBottom = pageHeight - metrics.buttonHintsHeight - metrics.verticalSpacing - 28;
  const int contentHeight = contentBottom - y;
  if (trackedDeviceCount == 0) {
    renderer.drawCenteredText(SMALL_FONT_ID, y + 10, tr(STR_CROWD_NO_DEVICES));
  } else {
    recon::drawScrollList(
        renderer, y, contentHeight, static_cast<int>(trackedDeviceCount), listTop, selectorIndex,
        [this](int index) {
          char mac[18];
          recon::macToString(trackedDevices[index].mac, mac, sizeof(mac));
          return std::string(mac);
        },
        [this, nowMs](int index) {
          char lastSeen[40];
          snprintf(lastSeen, sizeof(lastSeen), tr(STR_CROWD_LAST_SEEN_FORMAT),
                   static_cast<unsigned long>(static_cast<uint32_t>(nowMs - trackedDevices[index].lastSeenMs) / 1000));
          return std::string(lastSeen);
        });
  }

  const auto labels =
      mappedInput.mapLabels(tr(STR_EXIT), autoHop ? tr(STR_CROWD_MANUAL_HOP) : tr(STR_CROWD_AUTO_HOP), "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, tr(STR_CROWD_HOLD_SAVE_CSV), labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
