#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "PendingBuffer.h"
#include "ReconOui.h"
#include "ReconPromiscuous.h"
#include "activities/Activity.h"
#include "util/ButtonNavigator.h"

class VendorOuiActivity final : public Activity, public recon::PromiscuousConsumer {
 public:
  explicit VendorOuiActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("VendorOui", renderer, mappedInput), PromiscuousConsumer(recon::FrameFilter::MgmtOnly) {}

  ~VendorOuiActivity() override;

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return scanning; }
  bool skipLoopDelay() override { return scanning; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  enum class State { Menu, Scan, Result };

  struct ProbeRecord {
    uint8_t mac[6];
    char ssid[33];
    int8_t rssi;
  };

  struct DeviceEntry {
    uint8_t mac[6];
    char ssid[33];
    int8_t rssi;
  };

  static constexpr std::size_t MAX_DEVICES = 64;
  static constexpr std::size_t PENDING_CAPACITY = 24;
  static constexpr uint32_t HOP_INTERVAL_MS = 500;
  static constexpr uint32_t UPDATE_INTERVAL_MS = 1000;

  void onFrame(const uint8_t* payload, uint16_t len, int rssi) override;
  void startScan();
  void stopScan();
  void drainPending();
  void addProbe(const ProbeRecord& record);
  void openManualEntry();
  void showResult(const uint8_t* mac, bool fromScan);
  void saveToCsv();
  static bool parseMac(const char* text, uint8_t* mac);

  State state = State::Menu;
  bool scanning = false;
  bool resultFromScan = false;
  bool resultsIncomplete = false;
  uint8_t currentChannel = 1;
  uint32_t lastHopMs = 0;
  uint32_t lastUpdateMs = 0;
  recon::PendingBuffer<ProbeRecord, PENDING_CAPACITY> pending;
  ProbeRecord pendingBatch[PENDING_CAPACITY]{};
  std::atomic<bool> pendingOverflow{false};
  std::vector<DeviceEntry> devices;
  int menuIndex = 0;
  int selectorIndex = 0;
  int listTop = 0;
  ButtonNavigator buttonNavigator;
  std::string resultMac;
  std::string resultVendor;
  std::string bannerMsg;
  uint32_t bannerUntilMs = 0;
};
