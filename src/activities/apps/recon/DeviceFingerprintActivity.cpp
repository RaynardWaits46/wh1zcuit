#include "DeviceFingerprintActivity.h"

#include <EpdFontFamily.h>
#include <HalStorage.h>
#include <I18n.h>

#include <algorithm>
#include <cstdio>
#include <string>

#include "MappedInputManager.h"
#include "ReconCsv.h"
#include "ReconHelpers.h"
#include "ReconListView.h"
#include "components/UITheme.h"
#include "fontIds.h"

namespace {
constexpr unsigned long kBannerMs = 4000;
constexpr uint16_t kFcsLen = 4;

std::string signatureToString(const uint32_t signature) {
  char buf[9];
  snprintf(buf, sizeof(buf), "%08lX", static_cast<unsigned long>(signature));
  return buf;
}

std::string capabilities(const recon::Fingerprint& fp) {
  std::string caps;
  if (fp.ht) caps += "HT ";
  if (fp.vht) caps += "VHT ";
  if (fp.he) caps += "HE ";
  if (caps.empty()) return "None";
  caps.pop_back();
  return caps;
}
}  // namespace

// ---- RX callback (WiFi task) ----

void DeviceFingerprintActivity::onFrame(const uint8_t* payload, uint16_t len, int rssi) {
  if (len < kFcsLen) return;
  recon::Fingerprint fp;
  if (!recon::fingerprintProbeRequest(payload, len - kFcsLen, fp)) return;

  pending.push([&](FrameRecord& rec) {
    rec.fp = fp;
    rec.rssi = static_cast<int8_t>(rssi);
  });
}

// ---- lifecycle ----

void DeviceFingerprintActivity::onEnter() {
  Activity::onEnter();
  state = LIST_VIEW;
  devices.clear();
  devices.reserve(MAX_DEVICES);
  selectorIndex = 0;
  detailIndex = 0;
  listTop = 0;
  pending.reset();
  bannerMsg.clear();
  bannerUntil = 0;
  startSniffing();
  requestUpdate();
}

void DeviceFingerprintActivity::onExit() {
  Activity::onExit();
  stopSniffing();
}

DeviceFingerprintActivity::~DeviceFingerprintActivity() { recon::stopPromiscuousIfActive(this); }

// ---- promiscuous sniffing ----

void DeviceFingerprintActivity::startSniffing() {
  currentChannel = 1;
  recon::startPromiscuous(this, currentChannel);
  sniffing = true;
  lastHopTime = millis();
  lastUpdateTime = millis();
}

void DeviceFingerprintActivity::stopSniffing() {
  recon::stopPromiscuous();
  sniffing = false;
}

void DeviceFingerprintActivity::drainPending() {
  FrameRecord batch[PENDING_MAX];
  const int n = pending.drain(batch);
  if (n == 0) return;

  RenderLock lock;
  for (int i = 0; i < n; i++) {
    recon::recordSighting(devices, MAX_DEVICES, batch[i].fp, batch[i].rssi, millis());
  }
}

int DeviceFingerprintActivity::sharedSignatureCount(const int index) const {
  const uint32_t signature = devices[index].fp.signature;
  return static_cast<int>(
             std::count_if(devices.begin(), devices.end(),
                           [signature](const recon::DeviceRecord& d) { return d.fp.signature == signature; })) -
         1;
}

// ---- loop ----

void DeviceFingerprintActivity::loop() {
  if (state == DETAIL) {
    if (detailIndex >= static_cast<int>(devices.size()) || mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      state = LIST_VIEW;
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
      std::sort(devices.begin(), devices.end(),
                [](const recon::DeviceRecord& a, const recon::DeviceRecord& b) { return a.lastSeen > b.lastSeen; });
      if (selectorIndex >= static_cast<int>(devices.size())) {
        selectorIndex = devices.empty() ? 0 : static_cast<int>(devices.size()) - 1;
      }
    }
    requestUpdate();
  }

  const int count = static_cast<int>(devices.size());
  buttonNavigator.onNext([this, count] {
    if (count > 0) {
      selectorIndex = ButtonNavigator::nextIndex(selectorIndex, count);
      bannerMsg.clear();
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
    } else if (!devices.empty()) {
      detailIndex = selectorIndex;
      state = DETAIL;
    }
    requestUpdate();
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
}

// ---- CSV export ----

void DeviceFingerprintActivity::saveToCsv() {
  std::vector<recon::DeviceRecord> snapshot;
  {
    RenderLock lock;
    snapshot = devices;
  }
  Storage.mkdir("/recon", true);
  char filename[48];
  snprintf(filename, sizeof(filename), "/recon/fingerprints_%lu.csv", millis());

  String csv = "MAC,Randomized,Guess,Confidence,Basis,Signature,Capabilities,RSSI,Count\n";
  csv.reserve(80 + snapshot.size() * 112);
  for (const auto& d : snapshot) {
    char mac[18];
    recon::macToString(d.fp.srcMac, mac, sizeof(mac));
    csv += String(mac) + "," + (d.fp.randomizedMac ? "yes" : "no") + "," + recon::csvField(d.fp.guess).c_str() + "," +
           recon::confidenceLabel(d.fp.confidence) + "," + recon::csvField(d.fp.basis).c_str() + "," +
           signatureToString(d.fp.signature).c_str() + "," + capabilities(d.fp).c_str() + "," + String(d.rssi) + "," +
           String(d.count) + "\n";
  }
  bannerMsg = Storage.writeFile(filename, csv) ? "Saved to /recon" : "CSV save failed";
  bannerUntil = millis() + kBannerMs;
  requestUpdate();
}

// ---- render ----

void DeviceFingerprintActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();

  renderer.clearScreen();

  if (state == DETAIL && detailIndex < static_cast<int>(devices.size())) {
    const recon::DeviceRecord& d = devices[detailIndex];
    GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Device Detail");
    const int leftPad = metrics.contentSidePadding;
    int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 20;
    constexpr int lineH = 42;
    const auto field = [&](const char* label, const std::string& value) {
      renderer.drawText(SMALL_FONT_ID, leftPad, y, label, true, EpdFontFamily::BOLD);
      renderer.drawText(UI_10_FONT_ID, leftPad, y + 20, value.c_str());
      y += lineH;
    };

    char mac[18];
    recon::macToString(d.fp.srcMac, mac, sizeof(mac));
    field("MAC", std::string(mac) + (d.fp.randomizedMac ? "  (randomized)" : ""));
    field("Guess", d.fp.guess);
    field("Confidence", recon::confidenceLabel(d.fp.confidence));
    field("Basis", d.fp.basis);
    field("Signature", signatureToString(d.fp.signature) + "  (" + std::to_string(sharedSignatureCount(detailIndex)) +
                           " other MACs share it)");
    field("Capabilities", capabilities(d.fp));
    field("RSSI", std::to_string(d.rssi) + " dBm");
    field("Probes", std::to_string(d.count));
    field("Last seen", std::to_string((millis() - d.lastSeen) / 1000UL) + "s ago");

    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  // LIST_VIEW, also shown for a stale DETAIL index until loop() resets the state.
  const bool showBanner = !bannerMsg.empty() && millis() < bannerUntil;
  const std::string subtitle = showBanner ? bannerMsg : (std::to_string(devices.size()) + " devices");
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Device Fingerprint",
                 subtitle.c_str());
  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;

  if (devices.empty()) {
    renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2, "Scanning...");
  } else {
    recon::drawScrollList(
        renderer, contentTop, contentHeight, static_cast<int>(devices.size()), listTop, selectorIndex,
        [this](int i) {
          const recon::Fingerprint& fp = devices[i].fp;
          return std::string(fp.guess) + " (" + recon::confidenceLabel(fp.confidence) + ")";
        },
        [this](int i) {
          const recon::DeviceRecord& d = devices[i];
          char buf[56];
          char mac[18];
          recon::macToString(d.fp.srcMac, mac, sizeof(mac));
          snprintf(buf, sizeof(buf), "%s  %d dBm  %lux", mac, d.rssi, static_cast<unsigned long>(d.count));
          return std::string(buf);
        });
  }

  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, "Hold: CSV", labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
