#include "WardriveGoBridge.h"

#ifdef FREEINK_DEVICE_X4CLASSIC

#include <Arduino.h>
#include <Logging.h>
#include <NimBLEAdvertisementData.h>
#include <NimBLEAdvertising.h>
#include <NimBLECharacteristic.h>
#include <NimBLEDevice.h>
#include <NimBLEScan.h>
#include <NimBLEServer.h>
#include <NimBLEService.h>

#include <algorithm>
#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

namespace {
constexpr char SERVICE_UUID[] = "47686F73-7445-5350-4272-696467655376";
constexpr char RX_UUID[] = "0147686F-7374-4553-5042-726964675852";
constexpr char TX_UUID[] = "0247686F-7374-4553-5042-726964675854";
constexpr char CTRL_UUID[] = "0347686F-7374-4553-5042-72694C525443";
constexpr char OTA_UUID[] = "0447686F-7374-4553-5042-72694F544144";
std::atomic<WardriveGoBridge*> currentBridge{nullptr};

class CommandCallbacks final : public NimBLECharacteristicCallbacks {
  void onWrite(NimBLECharacteristic* characteristic, NimBLEConnInfo&) override {
    if (auto* bridge = currentBridge.load()) bridge->onWrite(characteristic);
  }
};

class TxCallbacks final : public NimBLECharacteristicCallbacks {
  void onSubscribe(NimBLECharacteristic*, NimBLEConnInfo&, uint16_t value) override {
    if (auto* bridge = currentBridge.load()) bridge->onSubscribe(value != 0);
  }
};

class ServerCallbacks final : public NimBLEServerCallbacks {
  void onConnect(NimBLEServer* server, NimBLEConnInfo& connection) override {
    auto* bridge = currentBridge.load();
    if (!bridge) return;
    bridge->onConnect();
    NimBLEDevice::stopAdvertising();
    server->updateConnParams(connection.getConnHandle(), 24, 40, 0, 500);
  }
  void onDisconnect(NimBLEServer*, NimBLEConnInfo&, int) override {
    if (auto* bridge = currentBridge.load()) bridge->onDisconnect();
  }
};

class BleScanCallbacks final : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice* device) override {
    if (auto* bridge = currentBridge.load()) bridge->onBleResult(device);
  }
};

CommandCallbacks commandCallbacks;
TxCallbacks txCallbacks;
ServerCallbacks serverCallbacks;
BleScanCallbacks bleScanCallbacks;

std::string_view trim(std::string_view text) {
  const size_t begin = text.find_first_not_of(" \t\r\n", 0);
  if (begin == std::string_view::npos) return {};
  const size_t end = text.find_last_not_of(" \t\r\n");
  return text.substr(begin, end - begin + 1);
}
}  // namespace

WardriveGoBridge::~WardriveGoBridge() { stop(); }

bool WardriveGoBridge::begin() {
  if (ready) return true;
  commandQueue = xQueueCreate(8, sizeof(Command));
  bleQueue = xQueueCreate(64, sizeof(BleRecord));
  if (!commandQueue || !bleQueue) {
    LOG_ERR("WARD", "Wardrive Go queue allocation failed");
    stop();
    return false;
  }
  if (!NimBLEDevice::init("iosESP")) {
    LOG_ERR("WARD", "Wardrive Go BLE initialization failed");
    stop();
    return false;
  }
  bleInitialized = true;
  currentBridge.store(this);
  NimBLEDevice::setMTU(247);
  const std::string address = NimBLEDevice::getAddress().toString();
  if (address.size() >= 17) {
    snprintf(deviceName, sizeof(deviceName), "iosESP-%c%c%c%c", toupper(address[12]), toupper(address[13]),
             toupper(address[15]), toupper(address[16]));
  } else {
    snprintf(deviceName, sizeof(deviceName), "iosESP-X4C");
  }
  NimBLEDevice::setDeviceName(deviceName);
#ifdef CROSSPOINT_VERSION
  constexpr const char* sourceVersion = CROSSPOINT_VERSION;
#else
  constexpr const char* sourceVersion = "2.0.0";
#endif
  unsigned major = 2;
  unsigned minor = 0;
  unsigned patch = 0;
  if (sscanf(sourceVersion, "%u.%u.%u", &major, &minor, &patch) < 2) {
    major = 2;
    minor = patch = 0;
  }
  snprintf(firmwareVersion, sizeof(firmwareVersion), "%u.%u.%u", major, minor, patch);

  NimBLEServer* server = NimBLEDevice::createServer();
  NimBLEService* service = server ? server->createService(SERVICE_UUID) : nullptr;
  if (!service) {
    LOG_ERR("WARD", "Wardrive Go GATT service creation failed");
    stop();
    return false;
  }
  server->setCallbacks(&serverCallbacks, false);
  NimBLECharacteristic* rx = service->createCharacteristic(RX_UUID, NIMBLE_PROPERTY::WRITE | NIMBLE_PROPERTY::WRITE_NR);
  tx = service->createCharacteristic(TX_UUID, NIMBLE_PROPERTY::NOTIFY);
  NimBLECharacteristic* control =
      service->createCharacteristic(CTRL_UUID, NIMBLE_PROPERTY::WRITE | NIMBLE_PROPERTY::WRITE_NR);
  const NimBLECharacteristic* ota =
      service->createCharacteristic(OTA_UUID, NIMBLE_PROPERTY::WRITE | NIMBLE_PROPERTY::WRITE_NR);
  if (!rx || !tx || !control || !ota) {
    LOG_ERR("WARD", "Wardrive Go characteristic creation failed");
    stop();
    return false;
  }
  rx->setCallbacks(&commandCallbacks);
  tx->setCallbacks(&txCallbacks);
  control->setCallbacks(&commandCallbacks);
  if (!server->start()) {
    LOG_ERR("WARD", "Wardrive Go GATT server start failed");
    stop();
    return false;
  }

  NimBLEAdvertising* advertising = NimBLEDevice::getAdvertising();
  NimBLEAdvertisementData primary;
  primary.setFlags(0x06);
  primary.addServiceUUID(SERVICE_UUID);
  NimBLEAdvertisementData scanResponse;
  scanResponse.setName(deviceName);
  if (!advertising->setAdvertisementData(primary) || !advertising->setScanResponseData(scanResponse)) {
    LOG_ERR("WARD", "Wardrive Go advertisement setup failed");
    stop();
    return false;
  }
  advertising->enableScanResponse(true);
  ready = true;
  if (!NimBLEDevice::startAdvertising()) {
    LOG_ERR("WARD", "Wardrive Go advertising failed");
    stop();
    return false;
  }
  return true;
}

void WardriveGoBridge::stop() {
  currentBridge.store(nullptr);
  ready = false;
  subscribed.store(false);
  connected.store(false);
  if (bleInitialized) {
    stopBleScan();
    if (NimBLEServer* server = NimBLEDevice::getServer()) {
      for (uint16_t peer : server->getPeerDevices()) server->disconnect(peer);
    }
    NimBLEDevice::stopAdvertising();
    NimBLEDevice::deinit(true);
    bleInitialized = false;
  }
  if (commandQueue) {
    vQueueDelete(commandQueue);
    commandQueue = nullptr;
  }
  if (bleQueue) {
    vQueueDelete(bleQueue);
    bleQueue = nullptr;
  }
  tx = nullptr;
  head = tail = 0;
  wasSubscribed = streaming = false;
  bleMode.store(false);
  captureEnabled = false;
  lastBleScanAttemptMs = 0;
}

void WardriveGoBridge::setCaptureEnabled(bool enabled) {
  captureEnabled = enabled;
  lastBleScanAttemptMs = 0;
  if (!enabled) {
    stopBleScan();
    if (bleQueue) xQueueReset(bleQueue);
  }
}

void WardriveGoBridge::onWrite(NimBLECharacteristic* characteristic) {
  if (!commandQueue) return;
  const std::string value = characteristic->getValue();
  Command command;
  if (value.empty() || value.size() > sizeof(command.data)) return;
  command.size = static_cast<uint16_t>(value.size());
  memcpy(command.data, value.data(), value.size());
  xQueueSend(commandQueue, &command, 0);
}

void WardriveGoBridge::onSubscribe(bool enabled) {
  if (subscribed.exchange(enabled) != enabled) linkGeneration.fetch_add(1);
}
void WardriveGoBridge::onConnect() {
  connected.store(true);
  linkGeneration.fetch_add(1);
}
void WardriveGoBridge::onDisconnect() {
  connected.store(false);
  subscribed.store(false);
  advertisePending.store(true);
  linkGeneration.fetch_add(1);
}

void WardriveGoBridge::onBleResult(const NimBLEAdvertisedDevice* device) {
  if (!device || !bleQueue) return;
  seenThisScan.fetch_add(1);
  BleRecord record;
  record.timestamp = millis();
  const std::string mac = device->getAddress().toString();
  if (mac.size() != 17) return;
  for (size_t i = 0; i < 17; ++i) record.mac[i] = static_cast<char>(toupper(static_cast<unsigned char>(mac[i])));
  record.publicAddress = device->getAddressType() == BLE_ADDR_PUBLIC || device->getAddressType() == BLE_ADDR_PUBLIC_ID;
  record.rssi = device->getRSSI();
  record.connectable = device->isConnectable();
  if (device->haveName()) {
    const std::string name = device->getName();
    record.nameSize = static_cast<uint8_t>(std::min(name.size(), sizeof(record.name)));
    memcpy(record.name, name.data(), record.nameSize);
  }
  if (device->haveManufacturerData()) {
    const std::string data = device->getManufacturerData();
    if (data.size() >= 2) {
      record.companyId = static_cast<uint8_t>(data[0]) | (static_cast<uint16_t>(static_cast<uint8_t>(data[1])) << 8);
    }
  }
  if (xQueueSend(bleQueue, &record, 0) != pdTRUE) dropped.fetch_add(1);
}

bool WardriveGoBridge::enqueue(uint8_t type, std::string_view payload) {
  if (!ready || !subscribed.load()) return false;
  const uint8_t next = static_cast<uint8_t>((tail + 1) % FRAME_COUNT);
  if (next == head) return false;
  Frame& frame = frames[tail];
  const size_t size = wardrive_go::encodeFrame(frame.data, sizeof(frame.data), type, replyId, payload);
  if (!size) return false;
  frame.size = static_cast<uint8_t>(size);
  tail = next;
  return true;
}

bool WardriveGoBridge::emit(const char* format, ...) {
  char line[wardrive_go::MAX_FRAME_SIZE - wardrive_go::FRAME_HEADER_SIZE];
  va_list args;
  va_start(args, format);
  const int length = vsnprintf(line, sizeof(line) - 1, format, args);
  va_end(args);
  if (length < 0 || static_cast<size_t>(length) >= sizeof(line) - 1) return false;
  line[length] = '\n';
  return enqueue(wardrive_go::FRAME_DATA, {line, static_cast<size_t>(length) + 1});
}

void WardriveGoBridge::sendCaps() {
  emit("WD:CAPS fw=%s chip=esp32s3 bands=2g ota=0 bt=1 gps=0 cap=0 chans=1,2,3,4,5,6,7,8,9,10,11", firmwareVersion);
}

void WardriveGoBridge::sendPlan() {
  char channels[40]{};
  size_t used = 0;
  for (unsigned channel = 1; channel <= 11; ++channel) {
    if (!(channelMask & (1u << channel))) continue;
    const int count = snprintf(channels + used, sizeof(channels) - used, "%s%u", used ? "," : "", channel);
    if (count <= 0 || static_cast<size_t>(count) >= sizeof(channels) - used) break;
    used += static_cast<size_t>(count);
  }
  emit("WD:PLAN chans=%s", channels);
}

void WardriveGoBridge::setChannelPlan(std::string_view text) {
  if (text.empty() || text == "all") {
    channelMask = ALL_CHANNELS;
    return;
  }
  uint16_t selected = 0;
  unsigned channel = 0;
  for (char c : text) {
    if (c >= '0' && c <= '9') {
      channel = std::min(100u, channel * 10 + static_cast<unsigned>(c - '0'));
    } else {
      if (channel >= 1 && channel <= 11) selected |= static_cast<uint16_t>(1u << channel);
      channel = 0;
    }
  }
  if (channel >= 1 && channel <= 11) selected |= static_cast<uint16_t>(1u << channel);
  channelMask = selected ? selected : ALL_CHANNELS;
}

void WardriveGoBridge::startStream() {
  if (streaming) {
    emit(bleMode.load() ? "WD:MODE mode=bt" : "WD:MODE mode=wifi");
    return;
  }
  streaming = true;
  aps = scans = 0;
  dropped.store(0);
  lastStatusMs = millis();
  sendCaps();
  if (bleMode.load()) {
    emit("WD:MODE mode=bt");
    emit("WD:BEGIN type=bt interval=0 channel=auto");
  } else {
    emit("WD:MODE mode=wifi");
    emit("WD:BEGIN type=wifi interval=0 channel=auto");
    sendPlan();
  }
}

void WardriveGoBridge::stopStream() {
  if (!streaming) return;
  streaming = false;
  stopBleScan();
  emit("WD:END reason=stop");
}

void WardriveGoBridge::setMode(bool ble) {
  if (bleMode.load() == ble) {
    emit(ble ? "WD:MODE mode=bt" : "WD:MODE mode=wifi");
    if (!streaming) startStream();
    return;
  }
  stopStream();
  if (bleQueue) xQueueReset(bleQueue);
  bleMode.store(ble);
  lastBleScanAttemptMs = 0;
  startStream();
}

void WardriveGoBridge::serviceBleScan(const uint32_t durationMs) {
  if (!ready || !bleMode.load() || !streaming || !captureEnabled || bleScanning) return;
  const uint32_t nowMs = millis();
  if (lastBleScanAttemptMs != 0 && nowMs - lastBleScanAttemptMs < 1000) return;
  lastBleScanAttemptMs = nowMs == 0 ? 1 : nowMs;
  NimBLEScan* scan = NimBLEDevice::getScan();
  scan->setActiveScan(false);
  scan->setInterval(80);
  scan->setWindow(48);
  scan->setMaxResults(0);
  scan->setScanCallbacks(&bleScanCallbacks, false);
  bleScanning = scan->start(durationMs, false, true);
  if (!bleScanning) emit("WD:ERR reason=bt_scan_failed");
}

void WardriveGoBridge::stopBleScan() {
  if (!bleScanning) return;
  NimBLEDevice::getScan()->stop();
  bleScanning = false;
}

void WardriveGoBridge::drainBleResults() {
  if (!bleMode.load() || !streaming || !captureEnabled || !bleQueue) return;
  BleRecord record;
  for (unsigned i = 0; i < 12 && xQueuePeek(bleQueue, &record, 0) == pdTRUE; ++i) {
    char line[wardrive_go::MAX_FRAME_SIZE - wardrive_go::FRAME_HEADER_SIZE];
    const size_t size =
        wardrive_go::formatBt(line, sizeof(line), record.timestamp, record.mac, record.publicAddress, record.rssi,
                              {record.name, record.nameSize}, record.companyId, record.connectable);
    if (!size || !enqueue(wardrive_go::FRAME_DATA, {line, size})) break;
    xQueueReceive(bleQueue, &record, 0);
    ++aps;
  }
}

void WardriveGoBridge::handleText(std::string_view text) {
  text = trim(text);
  if (text.empty()) return;
  if (text == "caps") {
    sendCaps();
  } else if (text == "info") {
    emit("iosESP %s chip=esp32s3 name=%s uptime=%lus", firmwareVersion, deviceName,
         static_cast<unsigned long>(millis() / 1000));
  } else if (text == "status") {
    if (bleMode.load())
      emit("WD:STATUS bt=%lu scans=%lu dropped=%lu", static_cast<unsigned long>(aps), static_cast<unsigned long>(scans),
           static_cast<unsigned long>(dropped.load()));
    else
      emit("WD:STATUS aps=%lu scans=%lu", static_cast<unsigned long>(aps), static_cast<unsigned long>(scans));
  } else if (text == "start") {
    startStream();
  } else if (text == "stop") {
    stopStream();
  } else if (text == "bt on") {
    setMode(true);
  } else if (text == "bt off") {
    setMode(false);
  } else if (text.starts_with("ch ")) {
    setChannelPlan(trim(text.substr(3)));
    sendPlan();
  } else if (text.starts_with("wdstream")) {
    if (text.find("stop") != std::string_view::npos) {
      stopStream();
    } else {
      const size_t flag = text.find("-ch");
      if (flag != std::string_view::npos) setChannelPlan(trim(text.substr(flag + 3)));
      if (text.find("-bt") != std::string_view::npos)
        setMode(true);
      else if (text.find("-wifi") != std::string_view::npos)
        setMode(false);
      else
        startStream();
    }
  }
}

void WardriveGoBridge::handleCommand(const Command& command) {
  wardrive_go::CommandView decoded{};
  if (!wardrive_go::decodeCommand(command.data, command.size, decoded)) return;
  if (decoded.framed) {
    replyId = decoded.id;
    enqueue(wardrive_go::FRAME_ACK);
  }
  handleText(decoded.text);
}

bool WardriveGoBridge::publishAp(uint32_t timestamp, std::string_view bssid, std::string_view ssid, int rssi,
                                 unsigned channel, const char* auth) {
  if (!streaming || !subscribed.load()) return false;
  if (bleMode.load() && !DUAL_SCAN) return true;
  if (channel < 1 || channel > 11 || !(channelMask & (1u << channel))) return true;
  char line[wardrive_go::MAX_FRAME_SIZE - wardrive_go::FRAME_HEADER_SIZE];
  const size_t size = wardrive_go::formatAp(line, sizeof(line), timestamp, bssid, ssid, rssi, channel, auth);
  if (!size || !enqueue(wardrive_go::FRAME_DATA, {line, size})) return false;
  ++aps;
  return true;
}

void WardriveGoBridge::tick() {
  if (!ready) return;
  const uint32_t nowMs = millis();
  if (advertisePending.load() && !connected.load() &&
      (lastAdvertisingRetryMs == 0 || nowMs - lastAdvertisingRetryMs >= 1000)) {
    lastAdvertisingRetryMs = nowMs;
    if (advertisePending.exchange(false) && !NimBLEDevice::getAdvertising()->isAdvertising() &&
        !NimBLEDevice::startAdvertising()) {
      advertisePending.store(true);
    }
  }
  const uint32_t generation = linkGeneration.load();
  const bool linkChanged = generation != observedGeneration;
  observedGeneration = generation;
  const bool nowSubscribed = subscribed.load();
  if (linkChanged || nowSubscribed != wasSubscribed) {
    stopBleScan();
    if (bleQueue) xQueueReset(bleQueue);
    wasSubscribed = nowSubscribed;
    head = tail = 0;
    streaming = false;
    bleMode.store(false);
    lastBleScanAttemptMs = 0;
    channelMask = ALL_CHANNELS;
    if (nowSubscribed) startStream();
  }
  Command command;
  while (commandQueue && xQueueReceive(commandQueue, &command, 0) == pdTRUE) handleCommand(command);
  drainBleResults();
  if (streaming && bleMode.load() && captureEnabled && bleScanning && !NimBLEDevice::getScan()->isScanning() &&
      uxQueueMessagesWaiting(bleQueue) == 0) {
    bleScanning = false;
    ++scans;
    lastScanSeen.store(seenThisScan.exchange(0));
    const uint32_t lost = dropped.exchange(0);
    lastScanDropped.store(lost);
    LOG_DBG("WARD", "BLE scan %lu: %lu seen, %lu sent, %lu dropped", static_cast<unsigned long>(scans),
            static_cast<unsigned long>(lastScanSeen.load()), static_cast<unsigned long>(aps),
            static_cast<unsigned long>(lost));
    emit("WD:STATUS bt=%lu scans=%lu dropped=%lu", static_cast<unsigned long>(aps), static_cast<unsigned long>(scans),
         static_cast<unsigned long>(lost));
    aps = 0;
  } else if (streaming && !bleMode.load() && static_cast<uint32_t>(millis() - lastStatusMs) >= 5000) {
    lastStatusMs = millis();
    emit("WD:STATUS aps=%lu scans=%lu", static_cast<unsigned long>(aps), static_cast<unsigned long>(scans));
    aps = 0;
  }
  for (unsigned sent = 0; sent < 8 && head != tail && subscribed.load(); ++sent) {
    const Frame& frame = frames[head];
    if (!tx->notify(frame.data, frame.size)) break;
    head = static_cast<uint8_t>((head + 1) % FRAME_COUNT);
  }
}

#endif
