#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>

#include "ReconPromiscuous.h"

namespace recon {

inline void macToString(const uint8_t* mac, char* output, const std::size_t outputSize) {
  snprintf(output, outputSize, "%02X:%02X:%02X:%02X:%02X:%02X", static_cast<unsigned int>(mac[0]),
           static_cast<unsigned int>(mac[1]), static_cast<unsigned int>(mac[2]), static_cast<unsigned int>(mac[3]),
           static_cast<unsigned int>(mac[4]), static_cast<unsigned int>(mac[5]));
}

inline void hopToNextChannel(uint8_t& currentChannel) {
  currentChannel = static_cast<uint8_t>((currentChannel % 13) + 1);
  setPromiscuousChannel(currentChannel);
}

}  // namespace recon
