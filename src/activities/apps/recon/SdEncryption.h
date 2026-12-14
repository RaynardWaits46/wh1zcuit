#pragma once

#include <strings.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <iterator>
#include <string_view>

namespace recon::sdcrypt {

constexpr size_t paddedSize(size_t length) { return length + (16 - length % 16); }

// The verify token lets anyone holding the card test guesses offline, so the
// vault takes a passphrase, not a short PIN.
constexpr size_t minPassphrase = 10;
constexpr size_t maxPassphrase = 64;

inline bool acceptablePassphrase(std::string_view passphrase) {
  return passphrase.size() >= minPassphrase && passphrase.size() <= maxPassphrase;
}

// Both copies remain recoverable if removing the source fails after publication.
template <typename Store>
bool publishFile(Store& storage, const char* source, const char* temp, const char* dest, bool complete) {
  if (!complete || storage.exists(dest) || !storage.rename(temp, dest)) {
    storage.remove(temp);
    return false;
  }
  return storage.remove(source);
}

inline bool eligibleName(std::string_view name) {
  const auto dot = name.rfind('.');
  if (dot == name.npos) return false;
  const auto ext = name.substr(dot);
  static constexpr std::string_view extensions[] = {".dat", ".cfg", ".csv", ".json", ".txt"};
  return std::any_of(std::begin(extensions), std::end(extensions), [ext](std::string_view allowed) {
    return ext.size() == allowed.size() && strncasecmp(ext.data(), allowed.data(), ext.size()) == 0;
  });
}

inline bool isEligibleExt(const char* name) { return name && eligibleName(name); }

inline bool hasTemporarySuffix(const char* name) {
  const char* ext = std::strrchr(name, '.');
  return ext && strcasecmp(ext, ".tmp") == 0;
}

// True when the file name is an encrypted (.benc) file produced by this tile.
inline bool isBencName(const char* name) {
  if (name == nullptr) return false;
  const size_t len = std::strlen(name);
  return len > 5 && strcasecmp(name + len - 5, ".benc") == 0;
}

}  // namespace recon::sdcrypt
