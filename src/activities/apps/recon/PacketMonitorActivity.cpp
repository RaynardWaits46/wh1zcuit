#include "PacketMonitorActivity.h"

#include <EpdFontFamily.h>
#include <I18n.h>

#include <cstdio>
#include <cstring>
#include <string>

#include "MappedInputManager.h"
#include "ReconHelpers.h"
#include "ReconPromiscuous.h"
#include "components/UITheme.h"
#include "fontIds.h"

// ---- RX callback (runs on the WiFi task, not a hard ISR) ----

void PacketMonitorActivity::onFrame(const uint8_t* buf, uint16_t len, int rssi) {
  (void)rssi;
  portENTER_CRITICAL(&statsMux);
  totalPackets++;
  intervalPackets++;
  if (currentChannel >= 1 && currentChannel <= 13) channelPackets[currentChannel]++;
  // Source MAC (802.11 header offset 10) into an open-addressed set for a cheap
  // unique-device estimate; no heap in the callback. Stop probing once the table
  // is full (count is already capped) so a saturated table doesn't scan all 256
  // slots under the spinlock for every new MAC.
  if (len >= 16 && uniqueMacCount < MAC_TABLE_SIZE) {
    uint64_t mac = 0;
    for (int i = 0; i < 6; i++) mac = (mac << 8) | buf[10 + i];
    const uint32_t start = static_cast<uint32_t>(mac) % MAC_TABLE_SIZE;
    for (int probe = 0; probe < MAC_TABLE_SIZE; probe++) {
      const uint32_t pos = (start + probe) % MAC_TABLE_SIZE;
      if (macTable[pos] == 0) {
        macTable[pos] = mac;
        uniqueMacCount++;
        break;
      }
      if (macTable[pos] == mac) break;  // already counted
    }
  }
  portEXIT_CRITICAL(&statsMux);

  // PCAP write happens here on the WiFi task; fileMux serializes with open/close
  // on the main task, and pcapFileOpen is re-checked under the lock so a frame
  // that passed the outer check can't write to a just-closed file.
  if (pcapRecording && pcapFileOpen) {
    if (isEapolPacket(buf, len)) eapolFound = true;
    if (xSemaphoreTake(fileMux, pdMS_TO_TICKS(50)) == pdTRUE) {
      // cppcheck-suppress knownConditionTrueFalse
      if (pcapFileOpen && !pcapWriteFailed.load(std::memory_order_relaxed)) writePcapPacket(buf, len);
      xSemaphoreGive(fileMux);
    }
  }
}

// ---- lifecycle ----

void PacketMonitorActivity::onEnter() {
  Activity::onEnter();
  if (!fileMux) fileMux = xSemaphoreCreateMutex();
  monitoring = false;
  totalPackets = 0;
  intervalPackets = 0;
  packetsPerSec = 0;
  currentChannel = 1;
  autoHop = true;
  memset(macTable, 0, sizeof(macTable));
  uniqueMacCount = 0;
  memset(channelPackets, 0, sizeof(channelPackets));
  lastUpdateTime = millis();
  lastHopTime = millis();
  pcapRecording = false;
  pcapFileOpen = false;
  pcapWriteFailed.store(false, std::memory_order_relaxed);
  packetsSaved.store(0, std::memory_order_relaxed);
  pcapFileSize.store(0, std::memory_order_relaxed);
  eapolFound = false;
  startMonitor();
  requestUpdate();
}

void PacketMonitorActivity::onExit() {
  Activity::onExit();
  // Teardown order matters: clear the RX callback FIRST so no new frame can enter
  // the PCAP path, then drain a callback that already passed the unlocked
  // pcapRecording/pcapFileOpen check before touching fileMux.
  stopMonitor();
  vTaskDelay(pdMS_TO_TICKS(60));  // > the 50ms fileMux timeout a drained callback could wait
  stopPcapRecording();
  if (fileMux) {
    // Delete only once no callback holds the mutex; if one is still stuck in an
    // SD write past the drain (a failing card), leak it rather than risk a
    // use-after-delete.
    if (xSemaphoreTake(fileMux, pdMS_TO_TICKS(1000)) == pdTRUE) {
      xSemaphoreGive(fileMux);
      vSemaphoreDelete(fileMux);
    }
    fileMux = nullptr;
  }
}

PacketMonitorActivity::~PacketMonitorActivity() { recon::stopPromiscuousIfActive(this); }

// ---- promiscuous monitor ----

void PacketMonitorActivity::startMonitor() {
  recon::startPromiscuous(this, currentChannel);
  monitoring = true;
}

void PacketMonitorActivity::stopMonitor() {
  monitoring = false;
  recon::stopPromiscuous();
}

void PacketMonitorActivity::setChannel(uint8_t ch) {
  if (ch < 1) ch = 1;
  if (ch > 13) ch = 13;
  currentChannel = ch;
  recon::setPromiscuousChannel(ch);
}

// ---- PCAP recording ----

void PacketMonitorActivity::startPcapRecording() {
  Storage.mkdir("/recon", true);
  Storage.mkdir("/recon/pcap", true);
  char filename[48];
  snprintf(filename, sizeof(filename), "/recon/pcap/capture_%lu.pcap", millis());
  pcapWriteFailed.store(false, std::memory_order_relaxed);
  pcapFile = Storage.open(filename, O_WRONLY | O_CREAT | O_TRUNC);
  if (!pcapFile) {
    pcapWriteFailed.store(true, std::memory_order_relaxed);
    return;
  }
  pcapFileOpen = true;
  packetsSaved.store(0, std::memory_order_relaxed);
  pcapFileSize.store(0, std::memory_order_relaxed);
  eapolFound = false;
  if (!writePcapHeader()) {
    pcapFile.close();
    pcapFileOpen = false;
    pcapWriteFailed.store(true, std::memory_order_relaxed);
    return;
  }
  pcapRecording = true;
}

void PacketMonitorActivity::stopPcapRecording() {
  pcapRecording = false;
  if (fileMux && xSemaphoreTake(fileMux, pdMS_TO_TICKS(1000)) == pdTRUE) {
    if (pcapFileOpen) {
      // A buffered write can fail only at close: report it like a short write.
      if (!pcapFile.close()) pcapWriteFailed.store(true, std::memory_order_relaxed);
      pcapFileOpen = false;
    }
    xSemaphoreGive(fileMux);
  }
}

bool PacketMonitorActivity::writePcapHeader() {
  struct __attribute__((packed)) {
    uint32_t magic = 0xa1b2c3d4;
    uint16_t versionMajor = 2;
    uint16_t versionMinor = 4;
    int32_t thisZone = 0;
    uint32_t sigFigs = 0;
    uint32_t snapLen = 65535;
    uint32_t network = 105;  // LINKTYPE_IEEE802_11
  } header;
  if (pcapFile.write(reinterpret_cast<const uint8_t*>(&header), sizeof(header)) != sizeof(header)) return false;
  pcapFileSize.store(sizeof(header), std::memory_order_relaxed);
  return true;
}

void PacketMonitorActivity::writePcapPacket(const uint8_t* data, uint16_t len) {
  const unsigned long now = millis();
  struct __attribute__((packed)) {
    uint32_t tsSec;
    uint32_t tsUsec;
    uint32_t inclLen;
    uint32_t origLen;
  } pktHeader = {static_cast<uint32_t>(now / 1000), static_cast<uint32_t>((now % 1000) * 1000), len, len};
  if (pcapFile.write(reinterpret_cast<const uint8_t*>(&pktHeader), sizeof(pktHeader)) != sizeof(pktHeader) ||
      pcapFile.write(data, len) != len) {
    pcapWriteFailed.store(true, std::memory_order_relaxed);  // main task stops the recording
    return;
  }
  pcapFileSize.fetch_add(sizeof(pktHeader) + len, std::memory_order_relaxed);
  packetsSaved.fetch_add(1, std::memory_order_relaxed);
}

bool PacketMonitorActivity::isEapolPacket(const uint8_t* data, uint16_t len) {
  if (len < 36) return false;
  // EAPOL ethertype 0x888E after the LLC/SNAP header; data-frame offset is 30,
  // QoS-data is 32, so scan the small window that covers both.
  for (int i = 30; i <= 33; i++) {
    if (data[i] == 0x88 && data[i + 1] == 0x8E) return true;
  }
  return false;
}

// ---- loop ----

void PacketMonitorActivity::loop() {
  if (!monitoring) return;
  const unsigned long now = millis();

  if (pcapRecording && pcapWriteFailed.load(std::memory_order_relaxed)) {
    stopPcapRecording();  // closes the file; the error stays on screen
    requestUpdate();
  }

  if (autoHop && now - lastHopTime >= HOP_INTERVAL_MS) {
    lastHopTime = now;
    recon::hopToNextChannel(currentChannel);
  }

  if (now - lastUpdateTime >= UPDATE_INTERVAL_MS) {
    portENTER_CRITICAL(&statsMux);
    const uint32_t recent = intervalPackets;
    intervalPackets = 0;
    portEXIT_CRITICAL(&statsMux);
    packetsPerSec = recent * 1000 / (now - lastUpdateTime);
    lastUpdateTime = now;
    requestUpdate();
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Left)) {
    autoHop = false;
    if (currentChannel > 1) setChannel(currentChannel - 1);
    requestUpdate();
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Right)) {
    autoHop = false;
    if (currentChannel < 13) setChannel(currentChannel + 1);
    requestUpdate();
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    if (mappedInput.getHeldTime() >= 500) {
      if (!pcapRecording) {
        startPcapRecording();
      } else {
        stopPcapRecording();
      }
    } else {
      autoHop = !autoHop;
    }
    requestUpdate();
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
}

// ---- render ----

void PacketMonitorActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int leftPad = metrics.contentSidePadding;

  // Snapshot the callback-written counters in one critical section.
  portENTER_CRITICAL(&statsMux);
  const uint32_t snapTotal = totalPackets;
  const uint32_t snapUnique = uniqueMacCount;
  uint32_t snapChannel[14];
  memcpy(snapChannel, channelPackets, sizeof(snapChannel));
  portEXIT_CRITICAL(&statsMux);

  renderer.clearScreen();

  std::string chInfo = "Channel " + std::to_string(currentChannel) + (autoHop ? " (auto)" : " (manual)");
  if (pcapRecording) chInfo += " REC";
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Packet Monitor",
                 chInfo.c_str());

  int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 10;
  const int fontH = renderer.getTextHeight(UI_10_FONT_ID);

  renderer.drawText(UI_10_FONT_ID, leftPad, y, ("Pkts/sec: " + std::to_string(packetsPerSec)).c_str(), true,
                    EpdFontFamily::BOLD);
  y += fontH + 10;
  renderer.drawText(UI_10_FONT_ID, leftPad, y, ("Total: " + std::to_string(snapTotal)).c_str());
  y += fontH + 10;
  renderer.drawText(UI_10_FONT_ID, leftPad, y, ("Unique MACs: " + std::to_string(snapUnique)).c_str());
  y += fontH + 30;

  // Per-channel bar chart.
  const int chartWidth = pageWidth - 2 * leftPad;
  const int chartHeight = 200;
  const int barWidth = chartWidth / 13;
  uint32_t maxPkts = 1;
  for (int ch = 1; ch <= 13; ch++) {
    if (snapChannel[ch] > maxPkts) maxPkts = snapChannel[ch];
  }
  for (int ch = 1; ch <= 13; ch++) {
    const int bx = leftPad + (ch - 1) * barWidth;
    int barH = static_cast<int>(snapChannel[ch] * chartHeight / maxPkts);
    if (barH < 2 && snapChannel[ch] > 0) barH = 2;
    renderer.fillRect(bx + 2, y + chartHeight - barH, barWidth - 4, barH, true);
    if (ch == currentChannel) renderer.drawRect(bx, y, barWidth, chartHeight, true);
    char label[4];
    snprintf(label, sizeof(label), "%d", ch);
    const int tw = renderer.getTextWidth(SMALL_FONT_ID, label);
    renderer.drawText(SMALL_FONT_ID, bx + (barWidth - tw) / 2, y + chartHeight + 3, label);
  }
  y += chartHeight + fontH + 10;

  if (!pcapRecording && pcapWriteFailed.load(std::memory_order_relaxed)) {
    renderer.drawText(UI_10_FONT_ID, leftPad, y, "REC stopped: SD write failed", true, EpdFontFamily::BOLD);
    y += fontH + 6;
  }
  if (pcapRecording) {
    char recStr[48];
    snprintf(recStr, sizeof(recStr), "REC: %lu packets, %lu KB",
             static_cast<unsigned long>(packetsSaved.load(std::memory_order_relaxed)),
             static_cast<unsigned long>(pcapFileSize.load(std::memory_order_relaxed)) / 1024);
    renderer.drawText(UI_10_FONT_ID, leftPad, y, recStr, true, EpdFontFamily::BOLD);
    y += fontH + 6;
    if (eapolFound) renderer.drawText(UI_10_FONT_ID, leftPad, y, "EAPOL!", true, EpdFontFamily::BOLD);
  }

  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), autoHop ? "Manual" : "Auto", "Ch-", "Ch+");
  GUI.drawButtonHints(renderer, labels.btn1, "Hold: REC", labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
