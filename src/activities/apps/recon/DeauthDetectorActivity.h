#pragma once
#include <freertos/FreeRTOS.h>
#include <freertos/portmacro.h>

#include <cstdint>

#include "ReconPromiscuous.h"
#include "activities/Activity.h"
#include "util/ButtonNavigator.h"

// WiFi deauth/disassoc monitor. Puts the radio in promiscuous mode, counts
// management frames while channel-hopping, logs recent deauth/disassoc events,
// and raises a spike alert. Frames arrive on the promiscuous RX callback (the
// WiFi task), so the shared counters/ring buffer are guarded by a portMUX
// spinlock, not the render lock. Uses requiresExclusiveRadio to take the radio
// from BLE.
class DeauthDetectorActivity final : public Activity, public recon::PromiscuousConsumer {
 public:
  explicit DeauthDetectorActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("DeauthDetector", renderer, mappedInput), PromiscuousConsumer(recon::FrameFilter::MgmtOnly) {}

  ~DeauthDetectorActivity() override;

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool skipLoopDelay() override { return state == MONITORING; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  void onFrame(const uint8_t* data, uint16_t len, int rssi) override;

  enum State { IDLE, MONITORING, ALERT_SPIKE };
  State state = IDLE;

  // Counters/ring buffer shared with the RX callback: guarded by statsMux.
  portMUX_TYPE statsMux = portMUX_INITIALIZER_UNLOCKED;
  uint32_t deauthCount = 0;
  uint32_t disassocCount = 0;
  uint32_t totalFrames = 0;
  uint32_t intervalDeauth = 0;

  struct DeauthEvent {
    uint8_t srcMac[6];
    uint8_t dstMac[6];
    uint8_t type;  // 0 = deauth, 1 = disassoc
    int8_t rssi;
  };
  static constexpr int EVENT_LOG_SIZE = 20;
  DeauthEvent eventLog[EVENT_LOG_SIZE]{};
  int eventLogHead = 0;
  int eventLogCount = 0;

  uint32_t spikeCount = 0;

  uint8_t currentChannel = 1;
  bool autoHop = true;

  unsigned long lastUpdateTime = 0;
  unsigned long lastHopTime = 0;
  static constexpr unsigned long UPDATE_INTERVAL_MS = 2000;
  static constexpr unsigned long HOP_INTERVAL_MS = 400;
  static constexpr int SPIKE_THRESHOLD = 5;

  int selectorIndex = 0;
  int listTop = 0;
  ButtonNavigator buttonNavigator;

  void startMonitor();
  void stopMonitor();
};
