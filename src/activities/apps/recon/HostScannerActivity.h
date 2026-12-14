#pragma once

#include <IPAddress.h>

#include <cstdint>
#include <optional>
#include <vector>

#include "activities/Activity.h"
#include "network/WifiPowerSaveGuard.h"

// On-network host/port scanner: rides the device's existing WiFi connection,
// sweeps the local subnet for live hosts with short TCP connects, then checks a
// host's common ports on request. Enumeration only; never joins a network or
// sends anything but connection attempts. Hold OK on the list to save CSV.
class HostScannerActivity final : public Activity {
 public:
  explicit HostScannerActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("HostScanner", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool skipLoopDelay() override { return state == SCANNING_HOSTS || state == PORT_SCANNING; }

 private:
  enum State { CHECKING_WIFI, SCANNING_HOSTS, HOST_LIST, PORT_SCANNING, PORT_RESULTS };

  struct Host {
    IPAddress ip;
    std::vector<uint16_t> openPorts;
  };

  static constexpr uint16_t COMMON_PORTS[] = {21, 22, 23, 25, 53, 80, 139, 443, 445, 993, 3389, 5900, 8080, 8443};
  static constexpr int NUM_PORTS = 14;

  State state = CHECKING_WIFI;
  std::vector<Host> hosts;
  int selectorIndex = 0;
  int listTop = 0;
  int scanProgress = 0;
  int scanTotal = 0;
  int portScanProgress = 0;
  int selectedHost = -1;
  IPAddress localIp;
  IPAddress subnetMask;
  // Hold the radio out of modem-sleep while a sweep runs so the TCP connects stay
  // responsive; applied once connected, released on exit.
  std::optional<WifiPowerSaveGuard> powerSaveGuard;

  void startHostScan();
  void scanNextHost();
  void startPortScan(int hostIndex);
  void scanNextPort();
  void saveToCsv();
};
