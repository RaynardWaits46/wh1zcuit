#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "TrackerDetect.h"
#include "activities/Activity.h"

// Passive BLE tracker detector: scans for Apple/Samsung/Tile/Google trackers and
// flags any that keep reappearing with you over time (a likely follower). No
// GATT, no storage, no transmit beyond the active scan request.
class TrackerDetectorActivity final : public Activity {
 public:
  explicit TrackerDetectorActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("TrackerDetector", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool skipLoopDelay() override { return scanning; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  struct TrackerRecord {
    std::string mac;
    recon::trackers::TrackerType type = recon::trackers::TrackerType::None;
    int rssi = 0;
    uint8_t seenCount = 0;
    unsigned long firstSeen = 0;
    unsigned long lastSeen = 0;
    bool flagged = false;
  };

  static constexpr int MAX_TRACKED = 50;
  static constexpr unsigned long SCAN_REFRESH_MS = 4000;

  std::vector<TrackerRecord> devices;
  int selectorIndex = 0;
  int listTop = 0;
  int alertCount = 0;
  bool scanning = false;
  bool scanInitialized = false;
  bool needsInit = false;
  bool radioError = false;
  unsigned long lastScanTime = 0;

  bool radioReleased() const;
  void startBleScan();
  void stopBleScan();
  void collectScanResults();
  void drawSpinnerView(const char* label);
};
