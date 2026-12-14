#include "WifiScannerActivity.h"

#include <EpdFontFamily.h>
#include <I18n.h>
#include <WiFi.h>

#include <algorithm>
#include <climits>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

#include "MappedInputManager.h"
#include "ReconHelpers.h"
#include "ReconListView.h"
#include "activities/RenderLock.h"
#include "components/UITheme.h"
#include "fontIds.h"

namespace {
float rssiToFraction(int32_t rssi) {
  constexpr int32_t kMin = -100;
  constexpr int32_t kMax = -30;
  if (rssi <= kMin) return 0.0f;
  if (rssi >= kMax) return 1.0f;
  return static_cast<float>(rssi - kMin) / static_cast<float>(kMax - kMin);
}

const char* qualityLabel(int32_t rssi) {
  if (rssi >= -50) return "Excellent";
  if (rssi >= -60) return "Good";
  if (rssi >= -70) return "Fair";
  return "Weak";
}

}  // namespace

// ---- lifecycle ----

void WifiScannerActivity::onEnter() {
  Activity::onEnter();
  state = SCANNING;
  viewMode = LIST_VIEW;
  channelViewMode = VIEW_SPECTRUM;
  networks.clear();
  selectorIndex = 0;
  listTop = 0;
  sortBySignal = true;
  targetIndex = -1;
  WiFi.mode(WIFI_STA);
  WiFi.disconnect();
  startScan();
  requestUpdate();
}

void WifiScannerActivity::onExit() {
  Activity::onExit();
  WiFi.scanDelete();
  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_OFF);
}

// ---- scan ----

void WifiScannerActivity::startScan() {
  state = SCANNING;
  selectorIndex = 0;
  listTop = 0;
  {
    RenderLock lock;
    networks.clear();
  }
  WiFi.scanDelete();
  WiFi.scanNetworks(true);  // async
}

void WifiScannerActivity::processScanResults() {
  const int16_t result = WiFi.scanComplete();
  if (result == WIFI_SCAN_RUNNING) return;

  std::vector<Network> found;
  if (result > 0) {
    found.reserve(result);
    for (int i = 0; i < result; i++) {
      Network net;
      net.ssid = WiFi.SSID(i).c_str();
      if (net.ssid.empty()) net.ssid = "(hidden)";
      net.rssi = WiFi.RSSI(i);
      net.channel = static_cast<uint8_t>(WiFi.channel(i));
      net.encType = static_cast<uint8_t>(WiFi.encryptionType(i));
      char bssid[18];
      recon::macToString(WiFi.BSSID(i), bssid, sizeof(bssid));
      net.bssid = bssid;
      found.push_back(std::move(net));
    }
    sortNetworks(found);
  }
  WiFi.scanDelete();

  {
    RenderLock lock;
    networks.swap(found);
    if (selectorIndex >= static_cast<int>(networks.size())) selectorIndex = 0;
  }
  state = LIST;
  requestUpdate();
}

void WifiScannerActivity::sortNetworks(std::vector<Network>& list) {
  if (sortBySignal) {
    std::sort(list.begin(), list.end(), [](const Network& a, const Network& b) { return a.rssi > b.rssi; });
  } else {
    std::sort(list.begin(), list.end(), [](const Network& a, const Network& b) { return a.ssid < b.ssid; });
  }
}

const char* WifiScannerActivity::encryptionString(uint8_t type) const {
  switch (type) {
    case WIFI_AUTH_OPEN:
      return "Open";
    case WIFI_AUTH_WEP:
      return "WEP";
    case WIFI_AUTH_WPA_PSK:
      return "WPA";
    case WIFI_AUTH_WPA2_PSK:
      return "WPA2";
    case WIFI_AUTH_WPA_WPA2_PSK:
      return "WPA/2";
    case WIFI_AUTH_WPA3_PSK:
      return "WPA3";
    case WIFI_AUTH_WPA2_WPA3_PSK:
      return "WPA2/3";
    default:
      return "?";
  }
}

const char* WifiScannerActivity::signalBars(int32_t rssi) {
  if (rssi >= -50) return "||||";
  if (rssi >= -60) return "|||.";
  if (rssi >= -70) return "||..";
  if (rssi >= -80) return "|...";
  return "....";
}

// ---- signal meter ----

void WifiScannerActivity::doMeasurement() {
  if (targetIndex < 0 || targetIndex >= static_cast<int>(networks.size())) return;

  const uint8_t ch = networks[targetIndex].channel;
  const std::string targetBssid = networks[targetIndex].bssid;

  const int n = WiFi.scanNetworks(false, true, false, 300, ch);  // sync, single channel

  int32_t found = -200;  // sentinel: not seen
  for (int i = 0; i < n; i++) {
    const uint8_t* bytes = WiFi.BSSID(i);
    if (!bytes) continue;
    char bssid[18];
    recon::macToString(bytes, bssid, sizeof(bssid));
    if (targetBssid == bssid) {
      found = WiFi.RSSI(i);
      break;
    }
  }
  WiFi.scanDelete();

  if (found == -200) {  // AP not seen this cycle: keep last value, no stats update
    requestUpdate();
    return;
  }

  currentRssi = found;
  sampleCount++;
  rssiSum += found;
  avgRssi = static_cast<int32_t>(rssiSum / sampleCount);
  if (sampleCount == 1) {
    minRssi = maxRssi = found;
  } else {
    if (found < minRssi) minRssi = found;
    if (found > maxRssi) maxRssi = found;
  }

  rssiHistory[rssiHistoryIndex] = found;
  rssiHistoryIndex = (rssiHistoryIndex + 1) % RSSI_HISTORY_SIZE;
  if (rssiHistoryCount < RSSI_HISTORY_SIZE) rssiHistoryCount++;
  requestUpdate();
}

// ---- channel analyzer ----

void WifiScannerActivity::analyzeChannels() {
  for (int ch = 1; ch <= 13; ch++) {
    channelData[ch] = ChannelInfo{0, -100, -100, 0, 0};
  }

  for (const auto& net : networks) {
    const int ch = net.channel;
    if (ch < 1 || ch > 13) continue;
    channelData[ch].apCount++;
    if (net.rssi > channelData[ch].strongestRssi) channelData[ch].strongestRssi = net.rssi;
    channelData[ch].rssiSum += net.rssi;
  }
  for (int ch = 1; ch <= 13; ch++) {
    if (channelData[ch].apCount > 0) {
      channelData[ch].avgRssi = static_cast<int32_t>(channelData[ch].rssiSum / channelData[ch].apCount);
    }
  }

  // Interference score with +/-2 channel overlap weighting.
  for (const auto& net : networks) {
    const int apCh = net.channel;
    if (apCh < 1 || apCh > 13) continue;
    int signalWeight = 100 + net.rssi;
    if (signalWeight < 1) signalWeight = 1;
    for (int target = 1; target <= 13; target++) {
      int dist = apCh - target;
      if (dist < 0) dist = -dist;
      if (dist > 2) continue;
      const int overlapPct = dist == 0 ? 100 : dist == 1 ? 70 : 30;
      channelData[target].interferenceScore += signalWeight * overlapPct / 100;
    }
  }
  recommendedChannel = findBestChannel();
}

int WifiScannerActivity::findBestChannel() const {
  static const int preferred[] = {1, 6, 11};
  int bestScore = INT32_MAX;
  int bestCh = 1;
  for (int p : preferred) {
    if (channelData[p].interferenceScore < bestScore) {
      bestScore = channelData[p].interferenceScore;
      bestCh = p;
    }
  }
  for (int ch = 1; ch <= 13; ch++) {
    if (channelData[ch].interferenceScore < bestScore) {
      bestScore = channelData[ch].interferenceScore;
      bestCh = ch;
    }
  }
  return bestCh;
}

// ---- loop ----

void WifiScannerActivity::loop() {
  if (state == SCANNING) {
    processScanResults();
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
    return;
  }

  if (state == DETAIL) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      state = LIST;
      requestUpdate();
    }
    return;
  }

  if (viewMode == SIGNAL_VIEW) {
    if (millis() - lastMeasureTime >= MEASURE_INTERVAL_MS) {
      lastMeasureTime = millis();
      doMeasurement();
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
      if (mappedInput.getHeldTime() >= 500) {
        analyzeChannels();  // populate channelData/recommendedChannel before the view reads them
        channelViewMode = VIEW_SPECTRUM;
        viewMode = CHANNEL_VIEW;
      } else {
        viewMode = LIST_VIEW;
      }
      requestUpdate();
      return;
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
    return;
  }

  if (viewMode == CHANNEL_VIEW) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      finish();
      return;
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
      startScan();
      viewMode = LIST_VIEW;
      requestUpdate();
      return;
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Left) ||
        mappedInput.wasReleased(MappedInputManager::Button::Right)) {
      channelViewMode = channelViewMode == VIEW_SPECTRUM ? VIEW_TABLE : VIEW_SPECTRUM;
      requestUpdate();
    }
    return;
  }

  // LIST_VIEW. X4C input map: the two side keys scroll the list; the four bottom
  // keys are discrete actions (Back=exit, Confirm=select/hold-views, Left=sort,
  // Right=rescan). Scroll stays on the side keys ONLY (not ButtonNavigator, which
  // also binds the bottom Left/Right) so scrolling can never trigger sort/rescan,
  // and rescan is off PageForward (which is the side-down key). All swap-aware.
  const int count = static_cast<int>(networks.size());
  const bool swap = mappedInput.isNavDirectionSwapped();
  const auto scrollNext = swap ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
  const auto scrollPrev = swap ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
  const auto sortBtn = swap ? MappedInputManager::Button::Right : MappedInputManager::Button::Left;
  const auto rescanBtn = swap ? MappedInputManager::Button::Left : MappedInputManager::Button::Right;

  if (count > 0 && mappedInput.wasReleased(scrollNext)) {
    selectorIndex = ButtonNavigator::nextIndex(selectorIndex, count);
    requestUpdate();
  }
  if (count > 0 && mappedInput.wasReleased(scrollPrev)) {
    selectorIndex = ButtonNavigator::previousIndex(selectorIndex, count);
    requestUpdate();
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    if (mappedInput.getHeldTime() >= 500) {
      if (viewMode == LIST_VIEW) {
        if (!networks.empty()) {
          targetIndex = selectorIndex;
          currentRssi = -100;
          minRssi = 0;
          maxRssi = -100;
          avgRssi = -100;
          sampleCount = 0;
          rssiSum = 0;
          rssiHistoryIndex = 0;
          rssiHistoryCount = 0;
          lastMeasureTime = 0;
          viewMode = SIGNAL_VIEW;
          requestUpdate();
        }
      }
    } else if (!networks.empty()) {
      detailIndex = selectorIndex;
      state = DETAIL;
      requestUpdate();
    }
    return;
  }

  if (mappedInput.wasReleased(sortBtn)) {
    sortBySignal = !sortBySignal;
    // Keep the cursor on the same network across the re-sort rather than on
    // whatever lands at its old index.
    std::string selectedBssid;
    if (selectorIndex >= 0 && selectorIndex < static_cast<int>(networks.size())) {
      selectedBssid = networks[selectorIndex].bssid;
    }
    {
      RenderLock lock;
      sortNetworks(networks);
      if (!selectedBssid.empty()) {
        const auto it = std::find_if(networks.begin(), networks.end(),
                                     [&selectedBssid](const Network& n) { return n.bssid == selectedBssid; });
        if (it != networks.end()) selectorIndex = static_cast<int>(it - networks.begin());
      }
    }
    requestUpdate();
  }

  if (mappedInput.wasReleased(rescanBtn)) {
    startScan();
    requestUpdate();
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
}

// ---- signal view render ----

void WifiScannerActivity::renderSignalView() {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  if (targetIndex < 0 || targetIndex >= static_cast<int>(networks.size())) return;

  const Network& target = networks[targetIndex];
  char headerSub[32];
  snprintf(headerSub, sizeof(headerSub), "Ch %d | Signal Meter", static_cast<int>(target.channel));
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, target.ssid.c_str(),
                 headerSub);

  int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 10;
  const int leftPad = metrics.contentSidePadding;

  char rssiText[16];
  snprintf(rssiText, sizeof(rssiText), "%d dBm", static_cast<int>(currentRssi));
  renderer.drawCenteredText(UI_12_FONT_ID, y, rssiText, true, EpdFontFamily::BOLD);
  y += renderer.getTextHeight(UI_12_FONT_ID) + 6;

  renderer.drawCenteredText(UI_10_FONT_ID, y, qualityLabel(currentRssi));
  y += renderer.getTextHeight(UI_10_FONT_ID) + 12;

  const int barMaxWidth = pageWidth - leftPad * 2;
  const int barHeight = 28;
  const int filledWidth = static_cast<int>(rssiToFraction(currentRssi) * static_cast<float>(barMaxWidth));
  renderer.drawRect(leftPad, y, barMaxWidth, barHeight, true);
  if (filledWidth > 2) renderer.fillRect(leftPad + 1, y + 1, filledWidth - 2, barHeight - 2, true);
  y += barHeight + 12;

  char statsText[48];
  if (sampleCount > 0) {
    snprintf(statsText, sizeof(statsText), "Min: %d  Avg: %d  Max: %d", static_cast<int>(minRssi),
             static_cast<int>(avgRssi), static_cast<int>(maxRssi));
  } else {
    snprintf(statsText, sizeof(statsText), "Waiting for samples...");
  }
  renderer.drawCenteredText(UI_10_FONT_ID, y, statsText);
  y += renderer.getTextHeight(UI_10_FONT_ID) + 16;

  if (rssiHistoryCount >= 2) {
    const int graphLeft = leftPad;
    const int graphWidth = pageWidth - leftPad * 2;
    const int graphBottom = pageHeight - metrics.buttonHintsHeight - metrics.verticalSpacing - 4;
    const int graphHeight = graphBottom - y;
    if (graphHeight > 10) {
      renderer.drawRect(graphLeft, y, graphWidth, graphHeight, true);
      int prevX = -1, prevY = -1;
      for (int i = 0; i < rssiHistoryCount; i++) {
        const int slot = rssiHistoryCount < RSSI_HISTORY_SIZE ? i : (rssiHistoryIndex + i) % RSSI_HISTORY_SIZE;
        const float frac = rssiToFraction(rssiHistory[slot]);
        const int px = graphLeft + 1 + (i * (graphWidth - 2)) / (rssiHistoryCount - 1);
        const int py = y + 1 + static_cast<int>((1.0f - frac) * static_cast<float>(graphHeight - 2));
        if (prevX >= 0) renderer.drawLine(prevX, prevY, px, py, true);
        prevX = px;
        prevY = py;
      }
    }
  }

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "List", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, "List / Hold:Ch", labels.btn3, labels.btn4);
}

// ---- channel spectrum render ----

void WifiScannerActivity::renderChannelSpectrum() {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();

  char subtitle[40];
  snprintf(subtitle, sizeof(subtitle), "%d APs  Best: Ch %d", static_cast<int>(networks.size()), recommendedChannel);
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Channel Analyzer", subtitle);

  const int headerBottom = metrics.topPadding + metrics.headerHeight;
  const int graphX = 30;
  const int graphY = headerBottom + 20;
  const int graphW = pageWidth - 50;
  const int graphH = 250;

  renderer.drawLine(graphX, graphY + graphH, graphX + graphW, graphY + graphH, true);
  renderer.drawLine(graphX, graphY, graphX, graphY + graphH, true);
  renderer.drawText(SMALL_FONT_ID, 0, graphY, "-30");
  renderer.drawText(SMALL_FONT_ID, 0, graphY + graphH / 2 - renderer.getTextHeight(SMALL_FONT_ID) / 2, "-65");
  renderer.drawText(SMALL_FONT_ID, 0, graphY + graphH - renderer.getTextHeight(SMALL_FONT_ID), "-100");

  const int chSpacing = graphW / 13;
  auto chToX = [&](int ch) { return graphX + (ch - 1) * chSpacing + chSpacing / 2; };

  for (int ch = 1; ch <= 13; ch++) {
    const int cx = chToX(ch);
    for (int py = graphY; py < graphY + graphH; py += 4) renderer.drawPixel(cx, py, true);
  }
  {
    const int rcx = chToX(recommendedChannel);
    renderer.drawRect(rcx - chSpacing / 2, graphY, chSpacing, graphH, true);
  }
  const int labelY = graphY + graphH + 3;
  for (int ch = 1; ch <= 13; ch++) {
    char label[4];
    snprintf(label, sizeof(label), "%d", ch);
    const int tw = renderer.getTextWidth(SMALL_FONT_ID, label);
    renderer.drawText(SMALL_FONT_ID, chToX(ch) - tw / 2, labelY, label);
  }

  for (const auto& net : networks) {
    const int apCh = net.channel;
    if (apCh < 1 || apCh > 13) continue;
    int32_t clamped = net.rssi;
    if (clamped > -30) clamped = -30;
    if (clamped < -100) clamped = -100;
    const int peakH = (clamped + 100) * graphH / 70;
    const int centerX = chToX(apCh);
    const int halfSpread = 2 * chSpacing;
    int prevPx = -1, prevPy = -1;
    for (int dx = -halfSpread; dx <= halfSpread; dx++) {
      const int px = centerX + dx;
      if (px < graphX || px > graphX + graphW) {
        prevPx = -1;
        continue;
      }
      const float normDist = static_cast<float>(dx < 0 ? -dx : dx) / static_cast<float>(chSpacing);
      float factor;
      if (normDist <= 0.5f) {
        factor = 1.0f;
      } else if (normDist <= 1.5f) {
        factor = 0.7f;
      } else {
        factor = 0.7f * (2.0f - normDist) / 0.5f;
        if (factor < 0.0f) factor = 0.0f;
      }
      const int py = graphY + graphH - static_cast<int>(peakH * factor);
      if (prevPx != -1) renderer.drawLine(prevPx, prevPy, px, py, true);
      prevPx = px;
      prevPy = py;
    }
  }

  const int barY = graphY + graphH + 25;
  const int barMaxH = 40;
  const int barW = chSpacing;
  int maxInterference = 1;
  for (int ch = 1; ch <= 13; ch++) {
    if (channelData[ch].interferenceScore > maxInterference) maxInterference = channelData[ch].interferenceScore;
  }
  for (int ch = 1; ch <= 13; ch++) {
    const int cx = chToX(ch);
    const int bx = cx - barW / 2 + 1;
    const int bw = barW - 2;
    int bh = channelData[ch].interferenceScore * barMaxH / maxInterference;
    if (bh < 1 && channelData[ch].interferenceScore > 0) bh = 1;
    if (bh > 0) renderer.fillRect(bx, barY + barMaxH - bh, bw, bh, true);
    if (ch == recommendedChannel) renderer.drawRect(bx - 1, barY, bw + 2, barMaxH, true);
  }

  char recBuf[40];
  snprintf(recBuf, sizeof(recBuf), "Recommended: Channel %d", recommendedChannel);
  renderer.drawCenteredText(UI_10_FONT_ID, barY + barMaxH + 10, recBuf, true, EpdFontFamily::BOLD);

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Rescan", "Table", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}

// ---- channel table render ----

void WifiScannerActivity::renderChannelTable() {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();

  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Channel Analyzer",
                 "Table View");

  const int headerBottom = metrics.topPadding + metrics.headerHeight;
  const int pad = metrics.contentSidePadding;
  const int colCh = pad;
  const int colAps = colCh + 42;
  const int colBest = colAps + 44;
  const int colAvg = colBest + 58;
  const int colBar = colAvg + 54;
  const int barMaxW = pageWidth - colBar - pad;
  const int rowH = renderer.getTextHeight(SMALL_FONT_ID) + 6;
  int y = headerBottom + 8;

  renderer.drawText(SMALL_FONT_ID, colCh, y, "Ch", true, EpdFontFamily::BOLD);
  renderer.drawText(SMALL_FONT_ID, colAps, y, "APs", true, EpdFontFamily::BOLD);
  renderer.drawText(SMALL_FONT_ID, colBest, y, "Best", true, EpdFontFamily::BOLD);
  renderer.drawText(SMALL_FONT_ID, colAvg, y, "Avg", true, EpdFontFamily::BOLD);
  renderer.drawText(SMALL_FONT_ID, colBar, y, "Interf", true, EpdFontFamily::BOLD);
  y += rowH + 2;
  renderer.drawLine(pad, y, pageWidth - pad, y, true);
  y += 4;

  int maxInterference = 1;
  for (int ch = 1; ch <= 13; ch++) {
    if (channelData[ch].interferenceScore > maxInterference) maxInterference = channelData[ch].interferenceScore;
  }
  const int hintsTop = pageHeight - metrics.buttonHintsHeight - metrics.verticalSpacing;

  for (int ch = 1; ch <= 13; ch++) {
    if (y + rowH > hintsTop) break;
    const ChannelInfo& info = channelData[ch];
    const bool isRec = ch == recommendedChannel;

    char chBuf[6];
    snprintf(chBuf, sizeof(chBuf), isRec ? ">%d" : "%d", ch);
    renderer.drawText(SMALL_FONT_ID, colCh, y, chBuf, true, isRec ? EpdFontFamily::BOLD : EpdFontFamily::REGULAR);

    char apsBuf[8];
    snprintf(apsBuf, sizeof(apsBuf), "%d", info.apCount);
    renderer.drawText(SMALL_FONT_ID, colAps, y, apsBuf);

    char bestBuf[8];
    if (info.apCount > 0) {
      snprintf(bestBuf, sizeof(bestBuf), "%d", static_cast<int>(info.strongestRssi));
    } else {
      bestBuf[0] = '-', bestBuf[1] = '\0';
    }
    renderer.drawText(SMALL_FONT_ID, colBest, y, bestBuf);

    char avgBuf[8];
    if (info.apCount > 0) {
      snprintf(avgBuf, sizeof(avgBuf), "%d", static_cast<int>(info.avgRssi));
    } else {
      avgBuf[0] = '-', avgBuf[1] = '\0';
    }
    renderer.drawText(SMALL_FONT_ID, colAvg, y, avgBuf);

    int barW = info.interferenceScore * barMaxW / maxInterference;
    if (barW < 1 && info.interferenceScore > 0) barW = 1;
    const int barH = rowH - 4;
    if (barW > 0) renderer.fillRect(colBar, y + 2, barW, barH, true);
    if (isRec) renderer.drawRect(colBar - 1, y + 1, barMaxW + 2, barH + 2, true);
    y += rowH;
  }

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Rescan", "Spectrum", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}

// ---- render ----

void WifiScannerActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();

  renderer.clearScreen();

  if (state == SCANNING) {
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "WiFi Analyzer");
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, tr(STR_SCANNING));
    renderer.displayBuffer();
    return;
  }

  if (state == DETAIL && detailIndex < static_cast<int>(networks.size())) {
    const auto& net = networks[detailIndex];
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, net.ssid.c_str());
    const int leftPad = metrics.contentSidePadding;
    int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 20;
    constexpr int lineH = 45;

    renderer.drawText(SMALL_FONT_ID, leftPad, y, "SSID", true, EpdFontFamily::BOLD);
    renderer.drawText(UI_10_FONT_ID, leftPad, y + 22, net.ssid.c_str());
    y += lineH;
    renderer.drawText(SMALL_FONT_ID, leftPad, y, "BSSID", true, EpdFontFamily::BOLD);
    renderer.drawText(UI_10_FONT_ID, leftPad, y + 22, net.bssid.c_str());
    y += lineH;
    renderer.drawText(SMALL_FONT_ID, leftPad, y, "RSSI", true, EpdFontFamily::BOLD);
    renderer.drawText(UI_10_FONT_ID, leftPad, y + 22,
                      (std::to_string(net.rssi) + " dBm  " + signalBars(net.rssi)).c_str());
    y += lineH;
    renderer.drawText(SMALL_FONT_ID, leftPad, y, "Channel", true, EpdFontFamily::BOLD);
    renderer.drawText(UI_10_FONT_ID, leftPad, y + 22, std::to_string(net.channel).c_str());
    y += lineH;
    renderer.drawText(SMALL_FONT_ID, leftPad, y, "Encryption", true, EpdFontFamily::BOLD);
    renderer.drawText(UI_10_FONT_ID, leftPad, y + 22, encryptionString(net.encType));

    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (viewMode == SIGNAL_VIEW) {
    renderSignalView();
    renderer.displayBuffer();
    return;
  }

  if (viewMode == CHANNEL_VIEW) {
    if (channelViewMode == VIEW_SPECTRUM) {
      renderChannelSpectrum();
    } else {
      renderChannelTable();
    }
    renderer.displayBuffer();
    return;
  }

  // LIST_VIEW
  const std::string subtitle = std::to_string(networks.size()) + " found | " + (sortBySignal ? "By Signal" : "By Name");
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "WiFi Analyzer",
                 subtitle.c_str());
  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;

  if (networks.empty()) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, tr(STR_NO_ENTRIES));
  } else {
    recon::drawScrollList(
        renderer, contentTop, contentHeight, static_cast<int>(networks.size()), listTop, selectorIndex,
        [this](int i) { return networks[i].ssid; },
        [this](int i) {
          const Network& net = networks[i];
          return std::string(signalBars(net.rssi)) + " " + std::to_string(net.rssi) + "dBm  Ch" +
                 std::to_string(net.channel) + "  " + encryptionString(net.encType);
        });
  }

  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), "Sort", "Rescan");
  GUI.drawButtonHints(renderer, labels.btn1, "Hold: Views", labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
