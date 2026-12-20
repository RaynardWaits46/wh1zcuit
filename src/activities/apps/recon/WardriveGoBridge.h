#pragma once

#ifdef FREEINK_DEVICE_X4CLASSIC

#include <freertos/FreeRTOS.h>
#include <freertos/queue.h>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string_view>

#include "WardriveGoProtocol.h"

class NimBLECharacteristic;
class NimBLEAdvertisedDevice;

class WardriveGoBridge final {
 public:
  // Experiment: in Bluetooth mode, alternate short BLE scans with Wi-Fi sweeps
  // and keep streaming WD:AP lines, so one reader covers both. Wardrive Go
  // documents one scan mode per board; flip this off if the app rejects AP
  // records while a board is in Bluetooth mode.
  static constexpr bool DUAL_SCAN = true;
  static constexpr uint32_t BLE_SCAN_MS = 10000;
  static constexpr uint32_t DUAL_BLE_SCAN_MS = 5000;

  ~WardriveGoBridge();

  bool begin();
  void stop();
  void tick();
  bool publishAp(uint32_t timestamp, std::string_view bssid, std::string_view ssid, int rssi, unsigned channel,
                 const char* auth);
  void noteScan() { ++scans; }
  bool isReady() const { return ready; }
  bool isConnected() const { return connected.load(); }
  bool isBleMode() const { return bleMode.load(); }
  bool isBleScanning() const { return bleScanning.load(); }
  void serviceBleScan(uint32_t durationMs = BLE_SCAN_MS);
  bool isCaptureEnabled() const { return captureEnabled; }
  // Devices reported by the last finished BLE scan, and records lost because
  // the hand-off queue was full. Shown on the reader to diagnose low counts.
  uint32_t lastBleScanSeen() const { return lastScanSeen.load(); }
  uint32_t lastBleScanDropped() const { return lastScanDropped.load(); }
  void setCaptureEnabled(bool enabled);

  void onWrite(NimBLECharacteristic* characteristic);
  void onSubscribe(bool enabled);
  void onConnect();
  void onDisconnect();
  void onBleResult(const NimBLEAdvertisedDevice* device);

 private:
  struct Command {
    uint16_t size = 0;
    uint8_t data[144]{};
  };
  struct Frame {
    uint8_t size = 0;
    uint8_t data[wardrive_go::MAX_FRAME_SIZE]{};
  };
  struct BleRecord {
    uint32_t timestamp = 0;
    char mac[18]{};
    char name[25]{};
    uint8_t nameSize = 0;
    int32_t companyId = -1;
    int8_t rssi = 0;
    bool publicAddress = false;
    bool connectable = false;
  };

  static constexpr uint8_t FRAME_COUNT = 32;
  static constexpr uint16_t ALL_CHANNELS = 0x0FFE;
  QueueHandle_t commandQueue = nullptr;
  QueueHandle_t bleQueue = nullptr;
  NimBLECharacteristic* tx = nullptr;
  std::array<Frame, FRAME_COUNT> frames{};
  std::atomic<bool> connected{false};
  std::atomic<bool> subscribed{false};
  std::atomic<bool> advertisePending{false};
  std::atomic<uint32_t> linkGeneration{0};
  bool ready = false;
  bool bleInitialized = false;
  bool wasSubscribed = false;
  bool streaming = false;
  std::atomic<bool> bleMode{false};
  std::atomic<bool> bleScanning{false};
  bool captureEnabled = false;
  uint32_t lastBleScanAttemptMs = 0;
  uint32_t observedGeneration = 0;
  uint32_t lastAdvertisingRetryMs = 0;
  uint8_t head = 0;
  uint8_t tail = 0;
  uint32_t replyId = 0;
  uint32_t aps = 0;
  uint32_t scans = 0;
  std::atomic<uint32_t> dropped{0};
  std::atomic<uint32_t> seenThisScan{0};
  std::atomic<uint32_t> lastScanSeen{0};
  std::atomic<uint32_t> lastScanDropped{0};
  uint32_t lastStatusMs = 0;
  uint16_t channelMask = ALL_CHANNELS;
  char deviceName[16]{};
  char firmwareVersion[16]{};

  bool enqueue(uint8_t type, std::string_view payload = {});
  bool emit(const char* format, ...);
  void handleCommand(const Command& command);
  void handleText(std::string_view text);
  void startStream();
  void stopStream();
  void sendCaps();
  void sendPlan();
  void setChannelPlan(std::string_view text);
  void setMode(bool ble);
  void stopBleScan();
  void drainBleResults();
};

#endif
