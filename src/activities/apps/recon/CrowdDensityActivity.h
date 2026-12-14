#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "CrowdDensity.h"
#include "PendingBuffer.h"
#include "ReconPromiscuous.h"
#include "activities/Activity.h"
#include "util/ButtonNavigator.h"

class CrowdDensityActivity final : public Activity, public recon::PromiscuousConsumer {
 public:
  explicit CrowdDensityActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("CrowdDensity", renderer, mappedInput), PromiscuousConsumer(recon::FrameFilter::MgmtOnly) {}

  ~CrowdDensityActivity() override;

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return captureActive; }
  bool skipLoopDelay() override { return captureActive; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  enum class State { Ready, Capturing };

  struct ProbeRecord {
    uint8_t mac[6];
    uint32_t seenAtMs;
  };

  static constexpr uint32_t WINDOW_MS = 5UL * 60 * 1000;
  static constexpr uint32_t DISPLAY_INTERVAL_MS = 2000;
  static constexpr uint32_t HOP_INTERVAL_MS = 500;
  static constexpr std::size_t MAX_TRACKED_DEVICES = 256;
  static constexpr std::size_t PENDING_CAPACITY = 16;

  void onFrame(const uint8_t* payload, uint16_t len, int rssi) override;
  void startCapture();
  void stopCapture();
  void drainPending();
  void rememberProbe(const ProbeRecord& record);
  void pruneExpiredDevices(uint32_t nowMs);
  void updateEstimate(uint32_t nowMs);
  void saveToCsv();

  State state = State::Ready;
  bool captureActive = false;
  bool autoHop = true;
  uint8_t currentChannel = 1;
  uint32_t captureStartedAtMs = 0;
  uint32_t lastHopMs = 0;
  uint32_t lastDisplayMs = 0;

  recon::PendingBuffer<ProbeRecord, PENDING_CAPACITY> pending;
  std::atomic<bool> pendingOverflow{false};
  recon::CrowdDeviceRecord trackedDevices[MAX_TRACKED_DEVICES]{};
  std::size_t trackedDeviceCount = 0;
  bool trackingIncomplete = false;
  uint32_t incompleteAtMs = 0;
  recon::CrowdDensityEstimate estimate{};

  int selectorIndex = 0;
  int listTop = 0;
  ButtonNavigator buttonNavigator;
  std::string bannerMsg;
  uint32_t bannerUntilMs = 0;
};
