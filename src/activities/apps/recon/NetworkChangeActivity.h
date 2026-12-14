#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "NetworkChange.h"
#include "activities/Activity.h"
#include "util/ButtonNavigator.h"

class NetworkChangeActivity final : public Activity {
 public:
  explicit NetworkChangeActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("NetworkChange", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  enum State { SCANNING, NO_BASELINE, LIST, DETAIL };
  static constexpr uint32_t RESCAN_INTERVAL_MS = 10000;
  static constexpr const char* BASELINE_PATH = "/recon/network_change.baseline";

  State state = SCANNING;
  std::vector<recon::NetworkRecord> baseline;
  std::vector<recon::NetworkRecord> current;
  recon::NetworkDiff diff;
  recon::NetworkChangeEntry detailEntry;
  int selectorIndex = 0;
  int listTop = 0;
  bool baselineLoaded = false;
  bool baselineInvalid = false;
  bool scanInProgress = false;
  bool scanFailed = false;
  bool scanHasResults = false;
  bool scanLimitHit = false;
  uint32_t lastScanStartedMs = 0;
  uint32_t bannerUntilMs = 0;
  std::string bannerMsg;

  void startScan();
  void processScanResults();
  void loadBaseline();
  void setBaseline();
  void saveToCsv();
  void rebuildDiff();
};
