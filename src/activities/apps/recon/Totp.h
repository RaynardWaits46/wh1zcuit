#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>

// Pure, native-testable TOTP/HOTP primitives (RFC 4226 / 6238). The activity
// (TotpActivity) owns the mbedtls HMAC, the internal-flash storage and the UI; these
// helpers are the deterministic pieces, verified against the RFC test vectors.
namespace recon::totp {

// Decode a Base32 (RFC 4648) string into bytes. Lowercase is accepted; padding
// and any non-alphabet characters are ignored. Returns the number of bytes
// written (capped at outLen).
inline int base32Decode(const char* input, uint8_t* output, int outLen) {
  static const char B32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  int bits = 0, val = 0, idx = 0;
  for (int i = 0; input[i] && idx < outLen; i++) {
    char c = input[i];
    if (c >= 'a' && c <= 'z') c -= 32;
    const char* p = strchr(B32, c);
    if (!p) continue;
    val = (val << 5) | static_cast<int>(p - B32);
    bits += 5;
    if (bits >= 8) {
      output[idx++] = static_cast<uint8_t>(val >> (bits - 8));
      bits -= 8;
    }
  }
  return idx;
}

// RFC 4226 dynamic truncation: reduce a 20-byte HMAC-SHA1 to a `digits`-length
// decimal code.
inline uint32_t truncate(const uint8_t hmac[20], int digits) {
  const int offset = hmac[19] & 0x0F;
  const uint32_t code = (static_cast<uint32_t>(hmac[offset] & 0x7F) << 24) |
                        (static_cast<uint32_t>(hmac[offset + 1]) << 16) |
                        (static_cast<uint32_t>(hmac[offset + 2]) << 8) | static_cast<uint32_t>(hmac[offset + 3]);
  uint32_t mod = 1;
  for (int i = 0; i < digits; i++) mod *= 10;
  return code % mod;
}

// Field sizes of a stored account (TotpActivity::Account).
inline constexpr size_t NAME_CAP = 32;
inline constexpr size_t SECRET_CAP = 65;

// A stored account is usable only when both strings end inside their fields,
// neither is empty, the secret is Base32 that decodes to at least one byte,
// and digits and period are values the code screen can show.
inline bool validAccount(const char* name, const char* secret, uint8_t digits, uint8_t period) {
  if (!memchr(name, '\0', NAME_CAP) || name[0] == '\0') return false;
  if (!memchr(secret, '\0', SECRET_CAP) || secret[0] == '\0') return false;
  const auto allowed = [](char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '2' && c <= '7') || c == ' ' || c == '=';
  };
  if (!std::all_of(secret, secret + strlen(secret), allowed)) return false;
  uint8_t key[40];
  const int n = base32Decode(secret, key, sizeof(key));
  memset(key, 0, sizeof(key));
  if (n <= 0) return false;
  return digits >= 6 && digits <= 8 && period >= 1 && period <= 120;
}

}  // namespace recon::totp
