#pragma once
#include <cstdint>
#include <string>
#include <vector>

#include "activities/Activity.h"
#include "util/ButtonNavigator.h"

// WiFi site survey: walk around while it scans APs every few seconds and streams
// each reading (BSSID, SSID, RSSI, channel) to a CSV on the SD card for later
// heat-mapping. Reuses the recon scan/harvest/CSV pattern and ReconListView.
class WifiHeatMapActivity final : public Activity {
 public:
  explicit WifiHeatMapActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("WifiHeatMap", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return state == LOGGING; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  enum State { IDLE, LOGGING, SUMMARY };

  struct ApReading {
    std::string bssid;
    std::string ssid;
    int rssi;
    int channel;
  };

  static constexpr int MAX_CURRENT = 30;
  static constexpr int MAX_UNIQUE = 500;
  static constexpr int MAX_DATA_POINTS = 10000;
  static constexpr unsigned long SCAN_INTERVAL_MS = 5000;

  State state = IDLE;
  ButtonNavigator buttonNavigator;
  int selectorIndex = 0;
  int listTop = 0;

  std::vector<ApReading> currentReadings;  // render-shared: swap under the render lock
  std::vector<std::string> seenBssids;     // unique BSSIDs, loop-task only

  int totalDataPoints = 0;
  int sampleCount = 0;
  bool scanRequested = false;

  std::string filename;
  unsigned long startTime = 0;
  unsigned long lastScanTime = 0;
  bool headerWriteFailed = false;
  bool maxPointsReached = false;
  bool writeError = false;

  void startLogging();
  void stopLogging();
  void processScanResults();
  bool isBssidSeen(const std::string& bssid) const;
};
