#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "activities/Activity.h"

// mDNS Browser (TOOLS): discover mDNS/Bonjour services on the local network.
// Pick a service type (or scan all), see the hosts that answer with IP/port,
// drill into a result for details, and optionally save the list to CSV. Brings
// up WiFi on demand and drops it on exit. The CSV is a LAN asset list, not
// sensitive credentials.
class MdnsBrowserActivity final : public Activity {
 public:
  explicit MdnsBrowserActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("MdnsBrowser", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return state == BROWSING; }

 private:
  enum State { CHECK_WIFI, SERVICE_SELECT, BROWSING, RESULTS, DETAIL };
  State state = CHECK_WIFI;

  struct ServiceResult {
    std::string hostname;
    std::string ip;
    uint16_t port = 0;
    std::string serviceType;
    std::string instanceName;
  };
  struct ServiceType {
    const char* type;
    const char* label;
    const char* description;
  };
  static constexpr int NUM_SERVICES = 10;
  static const ServiceType SERVICE_TYPES[NUM_SERVICES];

  std::vector<ServiceResult> results;
  int selectorIndex = 0;
  int detailIndex = 0;
  int listTop = 0;  // retained scroll position for drawScrollList
  bool mdnsStarted = false;

  void ensureWifi();
  void startDiscovery(int serviceIdx);
  void startDiscoveryAll();
  void queryService(const char* serviceType);
  void saveToCsv();
  void handleListInput(int& index, int count);
};
