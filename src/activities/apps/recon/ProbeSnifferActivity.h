#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "PendingBuffer.h"
#include "ReconPromiscuous.h"
#include "activities/Activity.h"
#include "util/ButtonNavigator.h"

// 802.11 probe-request sniffer: surfaces each requesting MAC, the requested
// SSID, RSSI, and channel, aggregated per (MAC, SSID). Built on the shared
// ReconPromiscuous helper. Frames are parsed (recon::parseProbeRequest) and
// copied into a fixed ring on the WiFi-task callback with no heap; the main
// loop drains the ring and aggregates into `entries` under the render lock.
class ProbeSnifferActivity final : public Activity, public recon::PromiscuousConsumer {
 public:
  explicit ProbeSnifferActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("ProbeSniffer", renderer, mappedInput), PromiscuousConsumer(recon::FrameFilter::MgmtOnly) {}

  ~ProbeSnifferActivity() override;

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool skipLoopDelay() override { return sniffing; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  void onFrame(const uint8_t* payload, uint16_t len, int rssi) override;

  enum State { SNIFFING_VIEW, DETAIL };

  struct ProbeEntry {
    uint8_t mac[6];
    std::string ssid;
    int rssi;
    uint8_t channel;
    uint32_t count;
    unsigned long lastSeen;
  };

  // Fixed callback->loop handoff record (no std::string, so the callback does
  // no heap under the spinlock).
  struct ProbeRecord {
    uint8_t mac[6];
    char ssid[33];
    int8_t rssi;
    uint8_t channel;
  };

  State state = SNIFFING_VIEW;
  std::vector<ProbeEntry> entries;  // main task + render; mutate under the render lock
  ButtonNavigator buttonNavigator;
  int selectorIndex = 0;
  int detailIndex = 0;
  int listTop = 0;
  bool sniffing = false;
  unsigned long lastUpdateTime = 0;
  unsigned long lastHopTime = 0;
  uint8_t currentChannel = 1;
  std::string bannerMsg;          // transient CSV-result status in the header
  unsigned long bannerUntil = 0;  // bannerMsg shown until this time
  static constexpr unsigned long UPDATE_INTERVAL_MS = 2000;
  static constexpr unsigned long HOP_INTERVAL_MS = 500;
  static constexpr int MAX_ENTRIES = 100;

  // Fixed drop-on-full buffer: records wait until the main loop drains them.
  static constexpr int PENDING_MAX = 32;
  recon::PendingBuffer<ProbeRecord, PENDING_MAX> pending;

  void startSniffing();
  void stopSniffing();
  void drainPending();
  void saveToCsv();
};
