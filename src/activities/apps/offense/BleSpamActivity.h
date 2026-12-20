#pragma once

#include <cstdint>

#include "BleSpamPayload.h"
#include "activities/Activity.h"

class BleSpamActivity final : public Activity {
 public:
  explicit BleSpamActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("BleSpam", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return state == BROADCASTING; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  enum State { DISCLAIMER, MENU, STARTING, BROADCASTING, RADIO_ERROR };

  static constexpr unsigned long ADV_INTERVAL_MS = 2000;
  static constexpr unsigned long APPLE_ACTION_INTERVAL_MS = 1000;
  static constexpr unsigned long DISPLAY_INTERVAL_MS = 1000;

  State state = DISCLAIMER;
  ble_spam::Type selectedType = ble_spam::Type::All;
  int menuIndex = static_cast<int>(ble_spam::Type::All);
  int listTop = 0;
  bool bleInitialized = false;
  bool randomAddressActive = false;
  uint32_t rotationIndex = 0;
  uint32_t updatedCount = 0;
  uint32_t failedCount = 0;
  unsigned long startedAt = 0;
  unsigned long lastAdvAt = 0;
  unsigned long lastDisplayAt = 0;

  bool radioReleased() const;
  void startBroadcasting();
  void stopBroadcasting();
  void releaseRadio();
  void sendNextAdvertisement();
  bool rotateAddress();
  static const char* typeName(ble_spam::Type type);
  static const char* typeDescription(ble_spam::Type type);
};
