#include "DeauthDetectorActivity.h"

#include <EpdFontFamily.h>
#include <I18n.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>

#include "MappedInputManager.h"
#include "ReconHelpers.h"
#include "ReconListView.h"
#include "ReconPromiscuous.h"
#include "components/UITheme.h"
#include "fontIds.h"

// ---- RX callback (runs on the WiFi task, not a hard ISR) ----

void DeauthDetectorActivity::onFrame(const uint8_t* data, uint16_t len, int rssi) {
  if (len < 24) return;                      // shorter than an 802.11 management header
  if (((data[0] >> 2) & 0x03) != 0) return;  // not a management frame
  const uint8_t subType = (data[0] >> 4) & 0x0F;

  portENTER_CRITICAL(&statsMux);
  totalFrames++;
  const bool isDeauth = subType == 0x0C;
  const bool isDisassoc = subType == 0x0A;
  if (isDeauth || isDisassoc) {
    if (isDeauth) {
      deauthCount++;
      intervalDeauth++;
    } else {
      disassocCount++;
    }
    DeauthEvent& ev = eventLog[eventLogHead];
    memcpy(ev.srcMac, data + 10, 6);  // Address 2 = transmitter
    memcpy(ev.dstMac, data + 4, 6);   // Address 1 = receiver
    ev.type = isDeauth ? 0 : 1;
    ev.rssi = static_cast<int8_t>(rssi);
    eventLogHead = (eventLogHead + 1) % EVENT_LOG_SIZE;
    if (eventLogCount < EVENT_LOG_SIZE) eventLogCount++;
  }
  portEXIT_CRITICAL(&statsMux);
}

// ---- lifecycle ----

void DeauthDetectorActivity::onEnter() {
  Activity::onEnter();
  state = IDLE;
  deauthCount = 0;
  disassocCount = 0;
  totalFrames = 0;
  intervalDeauth = 0;
  eventLogHead = 0;
  eventLogCount = 0;
  spikeCount = 0;
  currentChannel = 1;
  autoHop = true;
  selectorIndex = 0;
  listTop = 0;
  lastUpdateTime = millis();
  lastHopTime = millis();
  memset(eventLog, 0, sizeof(eventLog));
  requestUpdate();
}

void DeauthDetectorActivity::onExit() {
  Activity::onExit();
  if (state != IDLE) stopMonitor();
}

DeauthDetectorActivity::~DeauthDetectorActivity() { recon::stopPromiscuousIfActive(this); }

// ---- promiscuous monitor ----

void DeauthDetectorActivity::startMonitor() {
  recon::startPromiscuous(this, currentChannel);
  lastHopTime = millis();
  lastUpdateTime = millis();
  state = MONITORING;
}

void DeauthDetectorActivity::stopMonitor() {
  recon::stopPromiscuous();
  state = IDLE;
}

// ---- loop ----

void DeauthDetectorActivity::loop() {
  if (state == IDLE) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
      startMonitor();
      requestUpdate();
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
    return;
  }

  if (state == ALERT_SPIKE) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back) ||
        mappedInput.wasReleased(MappedInputManager::Button::Confirm) ||
        mappedInput.wasReleased(MappedInputManager::Button::Up) ||
        mappedInput.wasReleased(MappedInputManager::Button::Down)) {
      state = MONITORING;
      requestUpdate();
    }
    return;
  }

  // MONITORING
  const unsigned long now = millis();

  if (autoHop && now - lastHopTime >= HOP_INTERVAL_MS) {
    recon::hopToNextChannel(currentChannel);
    lastHopTime = now;
  }

  if (now - lastUpdateTime >= UPDATE_INTERVAL_MS) {
    lastUpdateTime = now;
    portENTER_CRITICAL(&statsMux);
    const uint32_t recent = intervalDeauth;
    intervalDeauth = 0;
    const int currentCount = eventLogCount;
    portEXIT_CRITICAL(&statsMux);

    if (currentCount > 0 && selectorIndex >= currentCount) selectorIndex = currentCount - 1;
    if (recent >= static_cast<uint32_t>(SPIKE_THRESHOLD)) {
      spikeCount = recent;
      state = ALERT_SPIKE;
      requestUpdate();
      return;  // don't let a same-tick button release act on the monitoring view
    }
    requestUpdate();
  }

  buttonNavigator.onNext([this] {
    portENTER_CRITICAL(&statsMux);
    const int count = eventLogCount;
    portEXIT_CRITICAL(&statsMux);
    if (count > 0) {
      selectorIndex = ButtonNavigator::nextIndex(selectorIndex, count);
      requestUpdate();
    }
  });
  buttonNavigator.onPrevious([this] {
    portENTER_CRITICAL(&statsMux);
    const int count = eventLogCount;
    portEXIT_CRITICAL(&statsMux);
    if (count > 0) {
      selectorIndex = ButtonNavigator::previousIndex(selectorIndex, count);
      requestUpdate();
    }
  });

  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    autoHop = !autoHop;
    requestUpdate();
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
    stopMonitor();
    finish();
  }
}

// ---- render ----

void DeauthDetectorActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();

  renderer.clearScreen();

  if (state == IDLE) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Deauth Detector");
    const int midY = (metrics.topPadding + metrics.headerHeight + pageHeight - metrics.buttonHintsHeight) / 2;
    renderer.drawCenteredText(UI_10_FONT_ID, midY - 30, "WiFi deauth/disassoc frame detector.");
    renderer.drawCenteredText(UI_10_FONT_ID, midY, "Press OK to start monitoring.");
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Start", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == ALERT_SPIKE) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Deauth Detector");
    const int midY = (metrics.topPadding + metrics.headerHeight + pageHeight - metrics.buttonHintsHeight) / 2;
    renderer.drawCenteredText(UI_12_FONT_ID, midY - 40, "SPIKE DETECTED", true, EpdFontFamily::BOLD);
    char buf[48];
    snprintf(buf, sizeof(buf), "%lu deauths in last interval", static_cast<unsigned long>(spikeCount));
    renderer.drawCenteredText(UI_10_FONT_ID, midY + 10, buf);
    renderer.drawCenteredText(SMALL_FONT_ID, midY + 50, "Press any button to continue");
    GUI.drawButtonHints(renderer, "Dismiss", "", "", "");
    renderer.displayBuffer();
    return;
  }

  // MONITORING: snapshot the counters AND event log in one critical section so
  // the RX callback can't tear the read, then render from the local copy.
  portENTER_CRITICAL(&statsMux);
  const uint32_t snapTotal = totalFrames;
  const uint32_t snapDeauth = deauthCount;
  const uint32_t snapDisassoc = disassocCount;
  const int snapCount = eventLogCount;
  const int snapHead = eventLogHead;
  DeauthEvent displayEvents[EVENT_LOG_SIZE];
  memcpy(displayEvents, eventLog, sizeof(displayEvents));
  portEXIT_CRITICAL(&statsMux);

  char chBuf[16];
  snprintf(chBuf, sizeof(chBuf), "Ch:%u%s", currentChannel, autoHop ? " auto" : "");
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Deauth Detector", chBuf);

  const int leftPad = metrics.contentSidePadding;
  int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 6;
  const int fontH = renderer.getTextHeight(UI_10_FONT_ID);

  char statBuf[80];
  snprintf(statBuf, sizeof(statBuf), "Frames: %lu   Deauth: %lu   Disassoc: %lu", static_cast<unsigned long>(snapTotal),
           static_cast<unsigned long>(snapDeauth), static_cast<unsigned long>(snapDisassoc));
  renderer.drawText(UI_10_FONT_ID, leftPad, y, statBuf, true, EpdFontFamily::BOLD);
  y += fontH + 8;
  renderer.drawLine(leftPad, y, pageWidth - leftPad, y, true);
  y += 6;

  if (snapCount == 0) {
    renderer.drawCenteredText(UI_10_FONT_ID, y + 20, "No deauth/disassoc frames captured yet.");
  } else {
    const int listTopY = y;
    const int listH = pageHeight - metrics.buttonHintsHeight - listTopY - 4;
    // Logical index 0 is the most recent event: array index (head - 1 - i).
    recon::drawScrollList(
        renderer, listTopY, listH, snapCount, listTop, selectorIndex,
        [&](int i) {
          const DeauthEvent& ev = displayEvents[(snapHead - 1 - i + EVENT_LOG_SIZE) % EVENT_LOG_SIZE];
          char mac[18];
          recon::macToString(ev.srcMac, mac, sizeof(mac));
          return std::string(ev.type == 0 ? "DEAUTH" : "DISASSOC") + "  " + mac;
        },
        [&](int i) {
          const DeauthEvent& ev = displayEvents[(snapHead - 1 - i + EVENT_LOG_SIZE) % EVENT_LOG_SIZE];
          char dst[18];
          recon::macToString(ev.dstMac, dst, sizeof(dst));
          char sub[40];
          snprintf(sub, sizeof(sub), "-> %s  RSSI:%d", dst, static_cast<int>(ev.rssi));
          return std::string(sub);
        });
  }

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), autoHop ? "Manual" : "Auto", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
