#pragma once

#include <cstdint>
#include <string>

// Pure, native-testable classic cipher transforms used by CipherActivity.
namespace recon::cipher {

inline std::string caesar(const std::string& s, int shift) {
  std::string out = s;
  shift = ((shift % 26) + 26) % 26;
  // cppcheck-suppress useStlAlgorithm
  for (char& c : out) {
    if (c >= 'a' && c <= 'z')
      c = static_cast<char>('a' + (c - 'a' + shift) % 26);
    else if (c >= 'A' && c <= 'Z')
      c = static_cast<char>('A' + (c - 'A' + shift) % 26);
  }
  return out;
}

inline std::string rot13(const std::string& s) { return caesar(s, 13); }

inline std::string vigenere(const std::string& s, const std::string& key) {
  if (key.empty()) return s;
  std::string out = s;
  int ki = 0;
  const int klen = static_cast<int>(key.size());
  // cppcheck-suppress useStlAlgorithm
  for (char& c : out) {
    if (c >= 'a' && c <= 'z') {
      const int k = (key[ki % klen] | 32) - 'a';
      c = static_cast<char>('a' + (c - 'a' + k) % 26);
      ki++;
    } else if (c >= 'A' && c <= 'Z') {
      const int k = (key[ki % klen] | 32) - 'a';
      c = static_cast<char>('A' + (c - 'A' + k) % 26);
      ki++;
    }
  }
  return out;
}

inline std::string xorCipher(const std::string& s, const std::string& key) {
  if (key.empty()) return s;
  std::string out = s;
  const int klen = static_cast<int>(key.size());
  for (int i = 0; i < static_cast<int>(out.size()); i++) {
    out[i] = static_cast<char>(out[i] ^ key[i % klen]);
  }
  return out;
}

inline std::string atbash(const std::string& s) {
  std::string out = s;
  // cppcheck-suppress useStlAlgorithm
  for (char& c : out) {
    if (c >= 'a' && c <= 'z')
      c = static_cast<char>('z' - (c - 'a'));
    else if (c >= 'A' && c <= 'Z')
      c = static_cast<char>('Z' - (c - 'A'));
  }
  return out;
}

inline std::string base64Encode(const std::string& s) {
  static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  std::string out;
  const uint8_t* d = reinterpret_cast<const uint8_t*>(s.data());
  const int n = static_cast<int>(s.size());
  for (int i = 0; i < n; i += 3) {
    uint32_t v = static_cast<uint32_t>(d[i]) << 16;
    if (i + 1 < n) v |= static_cast<uint32_t>(d[i + 1]) << 8;
    if (i + 2 < n) v |= d[i + 2];
    out += B64[(v >> 18) & 63];
    out += B64[(v >> 12) & 63];
    out += (i + 1 < n) ? B64[(v >> 6) & 63] : '=';
    out += (i + 2 < n) ? B64[v & 63] : '=';
  }
  return out;
}

inline std::string base64Decode(const std::string& s) {
  auto val = [](char c) -> int {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
  };
  std::string out;
  int buf = 0, bits = 0;
  for (char c : s) {
    const int v = val(c);
    if (v < 0) continue;
    buf = (buf << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out += static_cast<char>((buf >> bits) & 0xFF);
    }
  }
  return out;
}

}  // namespace recon::cipher
