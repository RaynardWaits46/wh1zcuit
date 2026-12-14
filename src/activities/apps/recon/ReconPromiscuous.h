#pragma once
#include <cstdint>

// Shared WiFi promiscuous-mode plumbing for the recon tiles. Owns radio
// bring-up/teardown and the one C RX callback, which routes each frame to the
// single active consumer. Consumers drive channel hopping and take the radio
// first via requiresExclusiveRadio.
namespace recon {

enum class FrameFilter : uint8_t { MgmtOnly, All };

inline bool acceptsFrame(const FrameFilter filter, const bool isMgmt) { return filter == FrameFilter::All || isMgmt; }

// Each consumer's own destructor must call stopPromiscuousIfActive(this); by
// the time this base destructor runs, the derived members are already gone.
class PromiscuousConsumer {
 public:
  explicit PromiscuousConsumer(const FrameFilter filter) : frameFilter(filter) {}

  const FrameFilter frameFilter;

  // Runs on the WiFi task: fast, no heap. `len` includes the 4-byte FCS.
  virtual void onFrame(const uint8_t* payload, uint16_t len, int rssi) = 0;

 protected:
  ~PromiscuousConsumer() = default;
};

void startPromiscuous(PromiscuousConsumer* consumer, uint8_t channel);
void stopPromiscuous();
// Destructor safety net: stops only if `consumer` is still the routed one.
void stopPromiscuousIfActive(const PromiscuousConsumer* consumer);
void setPromiscuousChannel(uint8_t channel);

}  // namespace recon
