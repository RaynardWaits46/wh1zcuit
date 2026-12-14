#pragma once

#include <cstdint>

#include "GhostMode.h"
#include "activities/Activity.h"

// Ghost Mode (DEFENSE): a stealth / opsec dashboard. RF Kill cuts the WiFi radio,
// Quick Wipe erases captured recon data from the SD card, a dead-man switch
// auto-wipes and RF-kills after a period of no input, and Randomize MAC sets a
// locally-administered WiFi MAC for the current session. Dead-man config
// persists. The pure logic lives in GhostMode.h and is unit-tested.
class GhostActivity final : public Activity {
 public:
  explicit GhostActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("Ghost", renderer, mappedInput) {}

  void onEnter() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }

 private:
  enum State { DASHBOARD, CONFIG_VIEW, CONFIRM_RF_KILL, CONFIRM_WIPE };

  static constexpr int DASH_ACTIONS = 4;   // RF Kill, Quick Wipe, Randomize MAC, Settings
  static constexpr int SETTING_COUNT = 2;  // Dead-man on/off, Dead-man timer
  static constexpr unsigned long DISPLAY_INTERVAL_MS = 1000;

  State state = DASHBOARD;
  int dashIndex = 0;
  int settingIndex = 0;

  bool deadManEnabled = false;
  uint16_t deadManMinutes = 30;

  unsigned long lastInput = 0;
  unsigned long lastDisplayMs = 0;
  bool rfKilled = false;
  bool wipeIncomplete = false;  // last quick or dead-man wipe left /recon behind
  char macStr[18] = {};

  void loadConfig();
  void saveConfig();
  void readMac();
  void randomizeMac();
  void executeRfKill();
  void executeQuickWipe();
  void checkDeadMan();
  void handleListInput(int& index, int count);
};
