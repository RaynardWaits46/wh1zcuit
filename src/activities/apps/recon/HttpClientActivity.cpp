#include "HttpClientActivity.h"

#include <GfxRenderer.h>
#include <I18n.h>
#include <WiFi.h>

#include <algorithm>
#include <memory>
#include <string>
#include <vector>

#include "MappedInputManager.h"
#include "activities/RenderLock.h"
#include "activities/network/WifiSelectionActivity.h"
#include "activities/util/KeyboardEntryActivity.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "network/HttpDownloader.h"
#include "util/ButtonNavigator.h"

void HttpClientActivity::onEnter() {
  Activity::onEnter();
  state = FETCHING;
  responseBody.clear();
  responseCode = 0;
  notConnected = false;
  scrollOffset = 0;
  totalLines = 0;
  promptUrl();
}

void HttpClientActivity::onExit() {
  if (WiFi.getMode() != WIFI_MODE_NULL) WiFi.disconnect(false);  // tile owns the link it raised
  responseBody.clear();
  Activity::onExit();
}

void HttpClientActivity::promptUrl() {
  const std::string prefill = url.empty() ? "https://" : url;
  startActivityForResult(
      std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, "URL", prefill, 256, InputType::Url),
      [this](const ActivityResult& result) {
        if (result.isCancelled) {
          finish();
          return;
        }
        url = std::get<KeyboardResult>(result.data).text;
        if (url.empty() || url == "https://" || url == "http://") {
          finish();
          return;
        }
        ensureWifiThenFetch();
      });
}

void HttpClientActivity::ensureWifiThenFetch() {
  state = FETCHING;
  notConnected = false;
  requestUpdate();

  if (WiFi.status() == WL_CONNECTED) {
    doFetch();
    return;
  }
  startActivityForResult(std::make_unique<WifiSelectionActivity>(renderer, mappedInput),
                         [this](const ActivityResult& result) {
                           if (!result.isCancelled && WiFi.status() == WL_CONNECTED) {
                             doFetch();
                           } else {
                             notConnected = true;
                             responseBody = "WiFi not connected";
                             responseCode = 0;
                             state = RESULT;
                             requestUpdate();
                           }
                         });
}

void HttpClientActivity::doFetch() {
  state = FETCHING;
  requestUpdate(true);  // force "Fetching..." before the blocking request

  responseBody.clear();
  scrollOffset = 0;
  totalLines = 0;
  const size_t cap = MAX_RESPONSE_BYTES;

  const unsigned long start = millis();
  const bool ok = HttpDownloader::fetchUrl(url, [this, cap](const uint8_t* data, size_t len) -> bool {
    if (responseBody.size() >= cap) return false;  // stop once capped
    const size_t take = std::min(len, cap - responseBody.size());
    responseBody.append(reinterpret_cast<const char*>(data), take);
    return responseBody.size() < cap;
  });
  responseTimeMs = millis() - start;
  responseCode = HttpDownloader::lastStatus();

  if (!ok && responseBody.empty()) {
    responseBody = "Request failed (status " + std::to_string(responseCode) + ")";
  }

  state = RESULT;
  requestUpdate();
}

void HttpClientActivity::handleScroll(int visibleLines) {
  const bool swap = mappedInput.isNavDirectionSwapped();
  const auto down = swap ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
  const auto up = swap ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
  const int totalPages = (visibleLines > 0) ? ((totalLines + visibleLines - 1) / visibleLines) : 1;
  const int maxOffset = (totalPages > 0) ? (totalPages - 1) * visibleLines : 0;

  if (mappedInput.wasReleased(down) || mappedInput.wasReleased(MappedInputManager::Button::Right)) {
    scrollOffset = std::min(scrollOffset + visibleLines, maxOffset);
    requestUpdate();
  }
  if (mappedInput.wasReleased(up) || mappedInput.wasReleased(MappedInputManager::Button::Left)) {
    scrollOffset = std::max(scrollOffset - visibleLines, 0);
    requestUpdate();
  }
}

void HttpClientActivity::loop() {
  using B = MappedInputManager::Button;
  if (state != RESULT) return;

  if (mappedInput.wasReleased(B::Back)) {
    finish();
    return;
  }
  if (mappedInput.wasReleased(B::Confirm)) {
    promptUrl();  // new request
    return;
  }

  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageHeight = renderer.getScreenHeight();
  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;
  const int lineHeight = renderer.getLineHeight(UI_10_FONT_ID);
  const int visibleLines = (lineHeight > 0) ? (contentHeight / lineHeight) : 1;
  handleScroll(visibleLines);
}

void HttpClientActivity::render(RenderLock&&) {
  renderer.clearScreen();
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();

  if (state == FETCHING) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "HTTP Client");
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, "Fetching...");
    renderer.displayBuffer();
    return;
  }

  // RESULT
  char subtitle[48];
  if (notConnected) {
    snprintf(subtitle, sizeof(subtitle), "offline");
  } else {
    snprintf(subtitle, sizeof(subtitle), "%d - %lums", responseCode, responseTimeMs);
  }
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "HTTP Client", subtitle);

  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;
  const int lineHeight = renderer.getLineHeight(UI_10_FONT_ID);
  const int textWidth = pageWidth - 2 * metrics.contentSidePadding;

  const std::vector<std::string> lines = renderer.wrappedText(UI_10_FONT_ID, responseBody.c_str(), textWidth, 400);
  totalLines = static_cast<int>(lines.size());
  const int visibleLines = (lineHeight > 0) ? (contentHeight / lineHeight) : 1;

  int y = contentTop;
  for (int i = scrollOffset; i < scrollOffset + visibleLines && i < totalLines; i++) {
    renderer.drawText(UI_10_FONT_ID, metrics.contentSidePadding, y, lines[i].c_str());
    y += lineHeight;
  }

  if (totalLines > visibleLines) {
    const int currentPage = (visibleLines > 0) ? (scrollOffset / visibleLines + 1) : 1;
    const int totalPages = (visibleLines > 0) ? ((totalLines + visibleLines - 1) / visibleLines) : 1;
    char pageBuf[24];
    snprintf(pageBuf, sizeof(pageBuf), "%d/%d", currentPage, totalPages);
    const int pageIndW = renderer.getTextWidth(SMALL_FONT_ID, pageBuf);
    const int pageIndY =
        pageHeight - metrics.buttonHintsHeight - metrics.verticalSpacing - renderer.getLineHeight(SMALL_FONT_ID);
    renderer.drawText(SMALL_FONT_ID, pageWidth - metrics.contentSidePadding - pageIndW, pageIndY, pageBuf);
  }

  const bool scrollable = totalLines > visibleLines;
  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "New", scrollable ? "^" : "", scrollable ? "v" : "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
