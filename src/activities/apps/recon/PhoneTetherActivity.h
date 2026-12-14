#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "PhoneTether.h"
#include "activities/Activity.h"

// BLE Leash (COMMS): a BLE proximity alarm. Scan and pick a nearby BLE device
// once, then monitor its signal and alert when it leaves range. The paired MAC is
// persisted so it is remembered between sessions. Passive scan only, no GATT or
// bond, so it suits devices with a stable address (phones randomize their MAC, so
// a true phone tether would need bonding). Proximity logic lives in PhoneTether.h
// and is unit-tested. Internal names keep the "tether" slug for the future bond.
class PhoneTetherActivity final : public Activity {
 public:
  explicit PhoneTetherActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("PhoneTether", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool skipLoopDelay() override { return scanning; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  enum State { SELECT, MONITORING, ALERT };

  struct Device {
    std::string mac;
    std::string name;
    int rssi = 0;
  };

  static constexpr int MAX_DEVICES = 60;
  static constexpr unsigned long LOST_TIMEOUT_MS = 15000;
  static constexpr unsigned long SELECT_REFRESH_MS = 3000;
  static constexpr unsigned long MONITOR_REFRESH_MS = 2000;

  State state = SELECT;

  // SELECT list: render-shared, mutated under the render lock.
  std::vector<Device> devices;
  int selectorIndex = 0;
  int listTop = 0;

  // Paired phone + live monitoring state.
  std::string targetMac;
  std::string targetName;
  int currentRssi = -127;
  bool targetSeen = false;
  unsigned long lastSeenTime = 0;

  // BLE lifecycle.
  bool scanning = false;
  bool scanInitialized = false;
  bool needsInit = false;
  bool radioError = false;
  unsigned long lastScanTime = 0;

  bool radioReleased() const;
  void startBleScan();
  void stopBleScan();
  void collectSelectResults();
  void collectMonitorResults();
  void loadTarget();
  void saveTarget();
  void beginMonitoring();
  void drawSpinnerView(const char* label) const;
};
