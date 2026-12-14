#pragma once

#include <string>

#include "activities/Activity.h"

// DNS Lookup (TOOLS): resolve a hostname to an IPv4 address and report the
// resolution time. Brings up WiFi on demand through the normal picker when not
// already associated, and drops that connection on exit. Stores nothing.
class DnsLookupActivity final : public Activity {
 public:
  explicit DnsLookupActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("DnsLookup", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;

 private:
  enum State { RESOLVING, RESULTS };
  State state = RESOLVING;

  std::string hostname;
  std::string resolvedIP;
  unsigned long resolutionTimeMs = 0;
  bool resolutionFailed = false;
  bool notConnected = false;

  void promptHostname();
  void ensureWifiThenResolve();
  void doResolve();
  void renderResults() const;
};
