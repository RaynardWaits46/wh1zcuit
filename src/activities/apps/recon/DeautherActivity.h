#pragma once

#include <esp_err.h>

#include <cstdint>
#include <string>
#include <vector>

#include "activities/Activity.h"

class DeautherActivity final : public Activity {
 public:
  explicit DeautherActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("Deauther", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool skipLoopDelay() override;
  bool requiresExclusiveRadio() const override { return true; }

 private:
  enum State { DISCLAIMER, SCANNING, SELECT_TARGET, DEAUTHING, RADIO_ERROR };

  struct AccessPoint {
    std::string ssid;
    uint8_t bssid[6]{};
    int32_t rssi = 0;
    uint8_t channel = 0;
  };

  static constexpr unsigned long TX_INTERVAL_MS = 100;

  State state = DISCLAIMER;
  std::vector<AccessPoint> accessPoints;
  bool wifiStarted = false;
  int selectorIndex = 0;
  int listTop = 0;
  int targetIndex = -1;
  uint32_t acceptedCount = 0;
  uint32_t rejectedCount = 0;
  esp_err_t lastTxError = ESP_OK;
  unsigned long startedAt = 0;
  unsigned long lastTxAt = 0;
  unsigned long lastStatusUpdateAt = 0;

  void startScan();
  void processScanResults();
  void startTest();
  void stopTest();
  esp_err_t transmitFrame(const AccessPoint& target);
};
