#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "ApHistory.h"
#include "activities/Activity.h"
#include "util/ButtonNavigator.h"

class ApHistoryActivity final : public Activity {
 public:
  explicit ApHistoryActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("ApHistory", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  enum State { SCANNING, LIST, DETAIL };

  static constexpr uint32_t RESCAN_INTERVAL_MS = 10000;

  State state = SCANNING;
  std::vector<recon::ApHistoryEntry> history;
  recon::ApHistoryEntry detailEntry{};
  int selectorIndex = 0;
  int listTop = 0;
  bool scanInProgress = false;
  bool historyIncomplete = false;
  uint32_t lastScanStartedMs = 0;
  uint32_t bannerUntilMs = 0;
  std::string bannerMsg;

  void startScan();
  void processScanResults();
  void sortHistory();
  void saveToCsv();
};
