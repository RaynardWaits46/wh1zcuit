#pragma once

#include <cstdint>

#include "SignalTriangulation.h"
#include "activities/Activity.h"

// Locate a WiFi AP by signal strength: pick a target, take three averaged RSSI
// readings while physically moving, then a diagram pointing at the strongest
// point. Active WiFi scan only; no association, no storage.
class SignalTriangulationActivity final : public Activity {
 public:
  explicit SignalTriangulationActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("SignalTriangulation", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool skipLoopDelay() override { return initialScanning || scanning; }

 private:
  enum State { SELECT_AP, TAKE_READINGS, RESULT };

  struct VisibleAp {
    char ssid[33];
    char bssid[18];
    int8_t rssi;
    uint8_t channel;
  };

  static constexpr int MAX_APS = 30;

  State state = SELECT_AP;

  // SELECT_AP
  VisibleAp apList[MAX_APS] = {};
  int apCount = 0;
  int apIndex = 0;
  int listTop = 0;
  bool initialScanning = false;

  // Chosen target
  char targetBssid[18] = {};
  char targetSsid[33] = {};

  // TAKE_READINGS / RESULT
  recon::triangulation::Reading readings[recon::triangulation::kReadingCount] = {};
  int currentReading = 0;
  bool scanning = false;
  int scanSamples = 0;
  int32_t rssiAccumulator = 0;

  void startInitialScan();
  void processInitialScan();
  void startReadingScan();
  void processReadingScan();
  void resetReadings();
};
