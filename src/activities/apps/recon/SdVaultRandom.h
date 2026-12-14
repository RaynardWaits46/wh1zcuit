#pragma once

#include <cstddef>
#include <cstdint>

namespace recon::sdcrypt {
void seedRandom();
bool randomBytes(uint8_t* out, size_t size);
}  // namespace recon::sdcrypt
