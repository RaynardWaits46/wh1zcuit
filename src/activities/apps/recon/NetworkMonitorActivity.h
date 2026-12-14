#pragma once

#include <cstdint>
#include <vector>

#include "NetworkMon.h"
#include "activities/Activity.h"

// Network Monitor (DEFENSE): a passive rogue-AP watch. Scans nearby APs and
// flags evil-twin conditions, an SSID advertised by multiple BSSIDs, and the
// sharper case of an open AP impersonating an otherwise-encrypted SSID. Reuses
// the WifiScanner async-scan + ReconListView pattern; classification lives in
// NetworkMon.h and is unit-tested. Yields the BLE radio via requiresExclusiveRadio.
class NetworkMonitorActivity final : public Activity {
 public:
  explicit NetworkMonitorActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("NetworkMonitor", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override { return true; }
  bool requiresExclusiveRadio() const override { return true; }

 private:
  enum State { SCANNING, LIST };

  State state = SCANNING;
  std::vector<recon::netmon::Finding> findings;  // render-shared: mutated under the render lock
  int flaggedCount = 0;
  int alertCount = 0;
  int selectorIndex = 0;
  int listTop = 0;

  void startScan();
  void processScanResults();
  const char* encryptionLabel(uint8_t authMode) const;
};
