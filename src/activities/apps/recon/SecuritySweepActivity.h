#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "SecuritySweep.h"
#include "activities/Activity.h"

// Security Sweep (DEFENSE): a one-shot counter-surveillance sweep. The WiFi phase
// flags camera-brand SSIDs and hidden/rogue APs; the BLE phase flags trackers
// (Apple/Samsung/Tile/Google) and known skimmer OUIs. WiFi runs first and is torn
// down before NimBLE comes up, gated on the shared-radio release. Produces a
// severity-ranked findings list with a summary. Classifiers live in
// SecuritySweep.h and TrackerDetect.h and are unit-tested.
class SecuritySweepActivity final : public Activity {
 public:
  explicit SecuritySweepActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("SecuritySweep", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool skipLoopDelay() override { return state == SCANNING; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  enum State { READY, SCANNING, RESULTS };

  struct Finding {
    std::string text;
    recon::sweep::Severity severity = recon::sweep::Severity::Info;
  };

  static constexpr int MAX_FINDINGS = 50;
  static constexpr unsigned long BLE_SCAN_MS = 5000;

  State state = READY;
  // Phases: 0 start WiFi, 1 wait WiFi, 2 bring up BLE, 3 wait BLE.
  int scanPhase = 0;
  std::vector<Finding> findings;
  int selectorIndex = 0;
  int listTop = 0;

  int camCount = 0;
  int hiddenApCount = 0;
  int trackerCount = 0;
  int skimmerCount = 0;

  bool bleInitialized = false;
  bool radioError = false;
  unsigned long bleScanStart = 0;

  bool radioReleased() const;
  void resetSweepState();
  void startSweep();
  void startWifiScan();
  bool processWifiScan();  // true once the scan has completed and been processed
  void startBleScan();
  void harvestBleScan();
  void addFinding(const std::string& text, recon::sweep::Severity severity);
};
