#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "PerimeterWatch.h"
#include "activities/Activity.h"

class PerimeterWatchActivity final : public Activity {
 public:
  explicit PerimeterWatchActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("PerimeterWatch", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return state == WATCHING; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  enum State { SETUP, WATCHING, REPORT, DETAIL };
  enum ScanPurpose { BASELINE_SCAN, WATCH_SCAN };

  static constexpr uint32_t SCAN_INTERVAL_MS = 60000;
  static constexpr uint32_t WATCH_REFRESH_MS = 5000;

  State state = SETUP;
  ScanPurpose scanPurpose = BASELINE_SCAN;
  std::vector<std::string> baseline;
  std::vector<recon::PerimeterIntrusion> intrusions;
  recon::PerimeterIntrusion detailEntry;
  int reportIndex = 0;
  int listTop = 0;
  bool baselineReady = false;
  bool baselineOverflow = false;
  bool intrusionOverflow = false;
  bool scanInProgress = false;
  bool scanFailed = false;
  uint32_t baselineCapturedMs = 0;
  uint32_t watchStartMs = 0;
  uint32_t lastScanMs = 0;
  uint32_t lastUiUpdateMs = 0;
  uint32_t bannerUntilMs = 0;
  std::string bannerMsg;

  void startBaselineScan();
  void startWatchScan();
  void processScanResults();
  void saveToCsv();
};
