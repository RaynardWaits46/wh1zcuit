#pragma once

#include <string>

// Shared CSV helpers for the recon tiles. Pure and display-free, so unit-tested
// natively.
namespace recon {

// One CSV field per RFC 4180: quote it when it holds a comma, quote, CR or LF,
// doubling any embedded quote. Device names and SSIDs are attacker-controlled,
// so an unescaped comma or newline would otherwise shift or split columns.
inline std::string csvField(const std::string& value) {
  if (value.find_first_of(",\"\r\n") == std::string::npos) return value;
  std::string out = "\"";
  for (char c : value) {
    if (c == '"') out += '"';
    out += c;
  }
  out += '"';
  return out;
}

}  // namespace recon
