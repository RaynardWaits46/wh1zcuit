#pragma once

#include <string>

#include "activities/Activity.h"

// HTTP Client (TOOLS): fetch a URL with a GET request and show the status code,
// response time, and a scrollable body. Built on CrossPoint's native
// HttpDownloader (HTTP and HTTPS). Brings up WiFi on demand and drops it on
// exit. Stores nothing.
class HttpClientActivity final : public Activity {
 public:
  explicit HttpClientActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("HttpClient", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;

 private:
  enum State { FETCHING, RESULT };
  State state = FETCHING;

  std::string url;
  std::string responseBody;
  int responseCode = 0;
  unsigned long responseTimeMs = 0;
  bool notConnected = false;

  int scrollOffset = 0;
  int totalLines = 0;
  static constexpr int MAX_RESPONSE_BYTES = 4096;

  void promptUrl();
  void ensureWifiThenFetch();
  void doFetch();
  void handleScroll(int visibleLines);
};
