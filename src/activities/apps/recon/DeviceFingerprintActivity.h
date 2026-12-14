#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "DeviceFingerprint.h"
#include "PendingBuffer.h"
#include "ReconPromiscuous.h"
#include "activities/Activity.h"
#include "util/ButtonNavigator.h"

// Probe-request device fingerprinter: guesses each requesting device's vendor
// or class from its probe elements (recon::fingerprintProbeRequest) and shows
// the confidence and basis behind every guess. Devices sharing a signature are
// likely one model, or one device behind several randomized MACs. Records are
// copied into a fixed buffer on the WiFi-task callback with no heap; the main
// loop drains them and aggregates per MAC under the render lock.
class DeviceFingerprintActivity final : public Activity, public recon::PromiscuousConsumer {
 public:
  explicit DeviceFingerprintActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("DeviceFingerprint", renderer, mappedInput), PromiscuousConsumer(recon::FrameFilter::MgmtOnly) {}

  ~DeviceFingerprintActivity() override;

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool skipLoopDelay() override { return sniffing; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  void onFrame(const uint8_t* payload, uint16_t len, int rssi) override;

  enum State { LIST_VIEW, DETAIL };

  struct FrameRecord {
    recon::Fingerprint fp;
    int8_t rssi;
  };

  State state = LIST_VIEW;
  std::vector<recon::DeviceRecord> devices;  // main task + render; mutate under the render lock
  ButtonNavigator buttonNavigator;
  int selectorIndex = 0;
  int detailIndex = 0;
  int listTop = 0;
  bool sniffing = false;
  unsigned long lastUpdateTime = 0;
  unsigned long lastHopTime = 0;
  uint8_t currentChannel = 1;
  std::string bannerMsg;
  unsigned long bannerUntil = 0;
  static constexpr unsigned long UPDATE_INTERVAL_MS = 2000;
  static constexpr unsigned long HOP_INTERVAL_MS = 500;
  static constexpr int MAX_DEVICES = 100;

  // Drop-on-full handoff buffer, drained by the main loop.
  static constexpr int PENDING_MAX = 32;
  recon::PendingBuffer<FrameRecord, PENDING_MAX> pending;

  void startSniffing();
  void stopSniffing();
  void drainPending();
  int sharedSignatureCount(int index) const;
  void saveToCsv();
};
