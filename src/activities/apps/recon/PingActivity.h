#pragma once

#include <string>
#include <vector>

#include "activities/Activity.h"

// Ping (TOOLS): a TCP-connect reachability test (connects to port 80 and times
// the handshake, since the device has no raw ICMP socket). Repeats every couple
// of seconds with running loss/RTT stats. Brings up WiFi on demand and drops it
// on exit. Stores nothing.
class PingActivity final : public Activity {
 public:
  explicit PingActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("Ping", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }

 private:
  enum State { PINGING, SUMMARY };
  State state = PINGING;

  std::string targetHost;
  bool notConnected = false;

  struct PingResult {
    bool success = false;
    unsigned long rttMs = 0;
  };

  std::vector<PingResult> results;
  static constexpr int MAX_DISPLAY_RESULTS = 5;
  static constexpr unsigned long PING_INTERVAL_MS = 2000;
  static constexpr int PING_PORT = 80;
  static constexpr unsigned long CONNECT_TIMEOUT_MS = 1000;  // < interval so input stays responsive
  unsigned long lastPingTime = 0;
  int totalSent = 0;
  int totalSuccess = 0;
  unsigned long minRtt = 0;
  unsigned long maxRtt = 0;
  unsigned long totalRtt = 0;

  void promptHost();
  void ensureWifiThenPing();
  void doPing();
  void renderPinging() const;
  void renderSummary() const;
};
