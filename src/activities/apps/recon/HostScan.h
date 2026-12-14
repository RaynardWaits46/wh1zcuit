#pragma once

#include <cstdint>
#include <cstdio>
#include <string>

// Pure IP/subnet math for the Host Scanner: no WiFi or display deps, so it is
// unit-tested natively. It works on explicit octets, not a uint32, to stay
// independent of the ESP stack's address byte order; the activity feeds it
// octets from IPAddress indexing. It scans the host portion within the last
// octet, which covers the common /24.../30 home-network layout.
namespace recon::hostscan {

inline std::string ipToString(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
  char buf[16];
  snprintf(buf, sizeof(buf), "%u.%u.%u.%u", a, b, c, d);
  return buf;
}

// Usable host addresses from the mask's last octet: (255 - mask) addresses less
// the broadcast. A single octet yields at most 254, so no extra cap is needed.
inline int hostCountForLastOctetMask(uint8_t maskLastOctet) {
  const int hosts = (0xFF - static_cast<int>(maskLastOctet)) - 1;
  return hosts < 0 ? 0 : hosts;
}

// The nth host's last octet: network base (local & mask) plus the host index.
inline uint8_t hostLastOctet(uint8_t localLastOctet, uint8_t maskLastOctet, int index) {
  return static_cast<uint8_t>((localLastOctet & maskLastOctet) + index);
}

}  // namespace recon::hostscan
