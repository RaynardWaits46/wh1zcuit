#pragma once

#include <string>
#include <vector>

#include "BleProximity.h"
#include "activities/Activity.h"

class BleProximityActivity final : public Activity {
 public:
  explicit BleProximityActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("BleProximity", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool skipLoopDelay() override { return scanning; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  static constexpr int MAX_DEVICES = 50;
  static constexpr unsigned long SCAN_REFRESH_MS = 4000;
  std::vector<recon::ble::ProximityDevice> devices;
  int selectorIndex = 0;
  int listTop = 0;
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
