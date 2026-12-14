#pragma once

#include <cstdint>

// Pure helpers for Ghost Mode (stealth/opsec tile): build a privacy MAC, decide
// when the dead-man switch fires, and cycle its timeout. No radio or storage
// deps, so these are unit-tested natively.
namespace recon::ghost {

// Force a 6-byte MAC to be locally-administered and unicast (a privacy MAC): set
// the locally-administered bit (0x02) and clear the multicast bit (0x01).
inline void makeLocallyAdministered(uint8_t* mac) { mac[0] = (mac[0] & 0xFC) | 0x02; }

// The dead-man switch fires once the device has gone untouched for timeoutMs.
inline bool deadManExpired(unsigned long lastInput, unsigned long now, unsigned long timeoutMs) {
  return now - lastInput >= timeoutMs;
}

// Cycle the dead-man timeout: 5 -> 15 -> 30 -> 60 -> 5 minutes.
inline uint16_t nextDeadManMinutes(uint16_t minutes) {
  if (minutes < 15) return 15;
  if (minutes < 30) return 30;
  if (minutes < 60) return 60;
  return 5;
}

}  // namespace recon::ghost
