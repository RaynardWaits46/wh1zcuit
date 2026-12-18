#pragma once

#include <HalStorage.h>
#include <IPAddress.h>
#include <freertos/FreeRTOS.h>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "NetGuard.h"
#include "activities/Activity.h"
#include "network/WifiPowerSaveGuard.h"

struct tcp_pcb;

// Defensive check of the WiFi network the reader is on, in two modes.
// Check asks whether the network is lying: captive portal, DNS rewriting or
// spoofing, TLS interception, peers reachable, weak security. Tripwire turns the
// reader into a tiny honeypot: it listens on a few attractive ports, logs who
// connects, and hangs up without reading a byte. Hold OK on results to save.
class NetworkGuardActivity final : public Activity {
 public:
  // Hand-off from lwIP's TCP/IP task (accept callback) to the activity loop.
  // Small fixed ring under a spinlock; when full, new hits are dropped rather
  // than blocking the TCP/IP task.
  struct HitQueue {
    struct Hit {
      uint32_t ip;
      uint16_t port;
    };
    static constexpr int kSize = 16;
    Hit items[kSize] = {};
    int head = 0;
    int count = 0;
    portMUX_TYPE lock = portMUX_INITIALIZER_UNLOCKED;

    void push(uint32_t ip, uint16_t port);
    bool pop(Hit& out);
  };

  explicit NetworkGuardActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("NetworkGuard", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool skipLoopDelay() override { return state == CHECK_RUNNING; }

 private:
  enum State { CHECKING_WIFI, MENU, CHECK_RUNNING, CHECK_RESULTS, TRIPWIRE };
  enum Step {
    STEP_FACTS,
    STEP_CAPTIVE,
    STEP_NXDOMAIN,
    STEP_KNOWN_NAMES,
    STEP_CLOCK,
    STEP_TLS,
    STEP_ISOLATION,
    STEP_DONE
  };

  struct Result {
    const char* name;
    recon::netguard::Verdict verdict;
    std::string detail;
  };

  static constexpr int kTripwireCapacity = 32;

  State state = CHECKING_WIFI;
  int menuIndex = 0;
  int selectorIndex = 0;
  int listTop = 0;
  std::string statusLine;
  // Transient "Saved" message in the header subtitle, like the other recon tiles.
  std::string bannerMsg;
  unsigned long bannerUntil = 0;

  // Check
  Step step = STEP_FACTS;
  std::vector<Result> results;
  recon::netguard::Verdict overall = recon::netguard::Verdict::Skipped;
  bool captive = false;
  bool clockTrusted = false;
  int sweepIndex = 0;
  int sweepTotal = 0;
  int peersAnswered = 0;

  // Tripwire
  tcp_pcb* listenPcbs[recon::netguard::kTripwirePortCount] = {};
  std::string listeningOn;
  recon::netguard::TripwireTable<kTripwireCapacity> tripwire;
  HalFile tripwireLog;
  bool tripwireLogOpen = false;
  bool tripwireWriteFailed = false;
  HitQueue hitQueue;

  std::optional<WifiPowerSaveGuard> powerSaveGuard;

  void addResult(const char* name, recon::netguard::Verdict verdict, std::string detail);
  void setStatus(std::string text);
  void startCheck();
  void runStep();
  void checkFacts();
  void checkCaptive();
  void checkNxdomain();
  void checkKnownNames();
  void checkClock();
  void checkTls();
  void sweepBatch();
  void saveReport();

  void startTripwire();
  void pollTripwire();
  void stopTripwire();

  void handleListInput(int count, int& index);
};
