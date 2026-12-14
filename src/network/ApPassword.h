#pragma once

#include <cstddef>
#include <cstdint>

// File Transfer hotspot password: a fresh one each time the hotspot starts,
// shown on screen and in the join QR code. 12 characters from a 31-symbol
// alphabet with no look-alikes (no 0/o, 1/l/i) gives about 59 bits, far past
// what WPA2 handshake cracking can reach while one session is open.
namespace appassword {

inline constexpr char ALPHABET[] = "23456789abcdefghjkmnpqrstuvwxyz";
inline constexpr size_t ALPHABET_SIZE = sizeof(ALPHABET) - 1;
inline constexpr size_t LENGTH = 12;
// Largest multiple of ALPHABET_SIZE below 256; bytes at or above it are
// skipped so every symbol is equally likely.
inline constexpr unsigned LIMIT = 256 - (256 % ALPHABET_SIZE);

// Maps random bytes to LENGTH symbols plus a terminator (out needs LENGTH + 1).
// Returns false if the bytes ran out before LENGTH symbols were accepted.
inline bool fromRandom(const uint8_t* rnd, size_t rndLen, char* out) {
  size_t n = 0;
  for (size_t i = 0; i < rndLen && n < LENGTH; i++) {
    if (rnd[i] >= LIMIT) continue;
    out[n++] = ALPHABET[rnd[i] % ALPHABET_SIZE];
  }
  out[n] = '\0';
  return n == LENGTH;
}

}  // namespace appassword
