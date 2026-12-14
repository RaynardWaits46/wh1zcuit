#pragma once
#include <HalStorage.h>  // HalFile
#include <freertos/FreeRTOS.h>
#include <freertos/portmacro.h>
#include <freertos/semphr.h>

#include <atomic>
#include <cstdint>

#include "ReconPromiscuous.h"
#include "activities/Activity.h"

// WiFi packet monitor. Promiscuous capture with per-channel counts, a unique-MAC
// estimate, and optional PCAP recording to SD. Counters are updated from the RX
// callback (WiFi task) under a portMUX spinlock; the PCAP file is guarded by a
// separate FreeRTOS mutex. Built on the shared ReconPromiscuous helper and uses
// the requiresExclusiveRadio seam.
class PacketMonitorActivity final : public Activity, public recon::PromiscuousConsumer {
 public:
  explicit PacketMonitorActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("PacketMonitor", renderer, mappedInput), PromiscuousConsumer(recon::FrameFilter::All) {}

  ~PacketMonitorActivity() override;

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool skipLoopDelay() override { return monitoring; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  void onFrame(const uint8_t* buf, uint16_t len, int rssi) override;

  bool monitoring = false;
  uint8_t currentChannel = 1;
  bool autoHop = true;

  // Counters shared with the RX callback: guarded by statsMux.
  portMUX_TYPE statsMux = portMUX_INITIALIZER_UNLOCKED;
  uint32_t totalPackets = 0;
  uint32_t intervalPackets = 0;
  uint32_t packetsPerSec = 0;
  uint32_t channelPackets[14]{};  // channels 1-13
  static constexpr int MAC_TABLE_SIZE = 256;
  uint64_t macTable[MAC_TABLE_SIZE]{};  // open-addressed set for a unique-MAC estimate
  uint32_t uniqueMacCount = 0;

  unsigned long lastUpdateTime = 0;
  unsigned long lastHopTime = 0;
  static constexpr unsigned long UPDATE_INTERVAL_MS = 2500;
  static constexpr unsigned long HOP_INTERVAL_MS = 500;

  // PCAP recording. The file is opened/closed on the main task and written from
  // the RX callback, so access is serialized by fileMux.
  bool pcapRecording = false;
  bool pcapFileOpen = false;
  SemaphoreHandle_t fileMux = nullptr;
  HalFile pcapFile;
  // Read by the renderer outside fileMux; these counters carry no guarded data.
  std::atomic<uint32_t> packetsSaved{0};
  std::atomic<uint32_t> pcapFileSize{0};
  bool eapolFound = false;
  // Set by the writer on the first short write; the main task then closes the
  // file and shows the error, so a full or failing card can't look like it's
  // still recording.
  std::atomic<bool> pcapWriteFailed{false};

  void startMonitor();
  void stopMonitor();
  void setChannel(uint8_t ch);

  void startPcapRecording();
  void stopPcapRecording();
  bool writePcapHeader();
  void writePcapPacket(const uint8_t* data, uint16_t len);
  static bool isEapolPacket(const uint8_t* data, uint16_t len);
};
