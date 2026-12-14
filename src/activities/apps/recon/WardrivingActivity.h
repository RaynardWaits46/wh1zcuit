#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "Wardriving.h"
#include "activities/Activity.h"

class WardrivingActivity final : public Activity {
 public:
  explicit WardrivingActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("Wardriving", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  static constexpr uint32_t SCAN_INTERVAL_MS = 10000;

  bool logging = false;
  bool scanRequested = false;
  bool scanFailed = false;
  bool networkLimitHit = false;
  std::vector<recon::SeenNetwork> networks;
  int selectorIndex = 0;
  int listTop = 0;
  uint32_t scanCount = 0;
  uint32_t lastScanMs = 0;
  uint32_t bannerUntilMs = 0;
  std::string filename;
  std::string bannerMsg;

  void startLogging();
  void stopLogging();
  void startScan();
  void processScanResults();
  bool appendNetworkToCsv(const recon::SeenNetwork& network);
};
