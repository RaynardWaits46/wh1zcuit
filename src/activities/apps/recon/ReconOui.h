#pragma once

#include <cstdint>
#include <string_view>

namespace recon {

std::string_view vendorForOui(uint32_t oui24);
std::string_view vendorForMac(const uint8_t* mac);

}  // namespace recon
