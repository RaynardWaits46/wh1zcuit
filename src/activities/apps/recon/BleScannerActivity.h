#pragma once
#include <NimBLEAddress.h>

#include <cstdint>
#include <string>
#include <vector>

#include "activities/Activity.h"
#include "util/ButtonNavigator.h"

class NimBLEClient;

// Passive BLE scan plus a GATT explorer: browse a device's services and
// characteristics and read their values, with hold-to-save CSV. Reimplemented
// on NimBLE; the .cpp documents the radio handoff with the BLE page turner.
class BleScannerActivity final : public Activity {
 public:
  explicit BleScannerActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("BleScanner", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool skipLoopDelay() override { return scanning; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  enum State { SCANNING_VIEW, CONNECTING, SERVICES, CHARACTERISTICS, CHAR_VALUE };

  struct BleDevice {
    std::string name;
    std::string mac;
    int rssi;
    NimBLEAddress address;
  };

  struct ServiceInfo {
    std::string uuid;
    std::string name;
    int charCount;
  };

  struct CharInfo {
    std::string uuid;
    std::string name;
    std::string value;
    uint8_t properties;
    bool canRead;
    bool canWrite;
    bool canNotify;
  };

  State state = SCANNING_VIEW;
  std::vector<BleDevice> devices;
  std::vector<ServiceInfo> services;
  std::vector<CharInfo> characteristics;
  ButtonNavigator buttonNavigator;

  int selectorIndex = 0;
  int listTop = 0;
  int selectedDevice = -1;
  int selectedService = -1;
  int selectedChar = -1;

  bool scanning = false;
  bool scanInitialized = false;
  bool needsInit = false;
  bool radioError = false;
  std::string bannerMsg;          // transient scan-view status (connect/CSV result)
  unsigned long bannerUntil = 0;  // bannerMsg shown until this time
  unsigned long lastScanTime = 0;

  NimBLEClient* client = nullptr;
  bool connected = false;

  static constexpr int MAX_DEVICES = 50;
  static constexpr unsigned long CSV_HOLD_MS = 500;
  static constexpr unsigned long SCAN_REFRESH_MS = 4000;

  // True once the page turner has released NimBLE (observation only; the host
  // yields it in response to requiresExclusiveRadio()).
  bool radioReleased() const;

  void startBleScan();
  void stopBleScan();
  void collectScanResults();
  void saveToCsv();

  void connectToDevice(int index);
  void disconnect();
  void enumerateServices();
  void enumerateCharacteristics(int serviceIndex);
  void readCharacteristic(int charIndex);

  void setListIndex(int index, int count);
  void drawSpinnerView(const char* label);
};
