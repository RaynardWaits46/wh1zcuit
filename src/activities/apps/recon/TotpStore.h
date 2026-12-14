#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "DeviceStore.h"
#include "Totp.h"

// Authenticator account store: format checks, load state, and the one-time
// move off the SD card. All I/O goes through Backend so every storage fault
// can be injected in host tests.
//
// Stored blob: 'T', version, count, 0, then count fixed 99-byte records
// (name[32], secret[65], digits, period). The legacy SD file is an int32
// little-endian count followed by the same records.
namespace recon::totp {

inline constexpr size_t RECORD = NAME_CAP + SECRET_CAP + 2;
inline constexpr size_t HEADER = 4;
inline constexpr int MAX_RECORDS = 16;
inline constexpr size_t STORE_MAX = HEADER + MAX_RECORDS * RECORD;
inline constexpr uint8_t STORE_VERSION = 1;

inline bool validRecord(const uint8_t* r) {
  return validAccount(reinterpret_cast<const char*>(r), reinterpret_cast<const char*>(r + NAME_CAP),
                      r[NAME_CAP + SECRET_CAP], r[NAME_CAP + SECRET_CAP + 1]);
}

// A store is valid only when the header, the exact length, and every record check out.
inline bool validStore(const uint8_t* buf, size_t len, int& count) {
  count = 0;
  if (len < HEADER || buf[0] != 'T' || buf[1] != STORE_VERSION || buf[3] != 0) return false;
  const int n = buf[2];
  if (n > MAX_RECORDS || len != HEADER + static_cast<size_t>(n) * RECORD) return false;
  for (int i = 0; i < n; i++) {
    if (!validRecord(buf + HEADER + static_cast<size_t>(i) * RECORD)) return false;
  }
  count = n;
  return true;
}

inline void writeHeader(uint8_t* buf, int count) {
  buf[0] = 'T';
  buf[1] = STORE_VERSION;
  buf[2] = static_cast<uint8_t>(count);
  buf[3] = 0;
}

// Converts a legacy file image to the store format in place (both headers are
// 4 bytes). False when the legacy image is incomplete or any record is invalid.
inline bool legacyToStore(uint8_t* buf, size_t len) {
  if (len < HEADER) return false;
  const int32_t c = static_cast<int32_t>(static_cast<uint32_t>(buf[0]) | (static_cast<uint32_t>(buf[1]) << 8) |
                                         (static_cast<uint32_t>(buf[2]) << 16) | (static_cast<uint32_t>(buf[3]) << 24));
  if (c < 0 || c > MAX_RECORDS || len != HEADER + static_cast<size_t>(c) * RECORD) return false;
  writeHeader(buf, c);
  int n = 0;
  return validStore(buf, len, n);
}

class Backend {
 public:
  virtual ~Backend() = default;
  virtual Io getBlob(uint8_t* buf, size_t& len) = 0;
  // True only when the committed value was read back and matched byte for byte.
  virtual bool setBlob(const uint8_t* buf, size_t len) = 0;
  // Ok if a stored blob exists, Missing if not, Error if that can't be told.
  virtual Io present() = 0;
  // True when the stored blob exists and equals buf exactly.
  virtual bool storedEquals(const uint8_t* buf, size_t len) = 0;
  virtual Io readLegacy(uint8_t* buf, size_t& len) = 0;
  // Removes the legacy file, then its folder only if empty.
  virtual bool removeLegacy() = 0;
};

enum class Load {
  New,         // verifiably nothing stored and no legacy file: safe to create
  Ready,       // a valid store was loaded
  Unreadable,  // stored data or a pending legacy import can't be used; don't overwrite
};

// buf must hold STORE_MAX bytes. On Ready, buf/len/count describe the store.
inline Load load(Backend& b, uint8_t* buf, size_t& len, int& count) {
  count = 0;
  len = STORE_MAX;
  const Io r = b.getBlob(buf, len);
  if (r == Io::Ok) return validStore(buf, len, count) ? Load::Ready : Load::Unreadable;
  if (r == Io::Error) return Load::Unreadable;
  // Nothing stored. A legacy file still on the card means its import didn't
  // finish; saving now would orphan it, so wait until migration succeeds.
  size_t probe = 0;
  const Io legacy = b.readLegacy(buf, probe);
  return legacy == Io::Missing ? Load::New : Load::Unreadable;
}

enum class Migration { NoLegacy, Imported, CleanedUp, Pending, Conflict, LegacyInvalid };

// buf must hold STORE_MAX + 1 bytes (one extra detects an oversized file).
inline Migration migrate(Backend& b, uint8_t* buf) {
  size_t len = STORE_MAX + 1;
  const Io legacy = b.readLegacy(buf, len);
  if (legacy == Io::Missing) return Migration::NoLegacy;
  if (legacy != Io::Ok || !legacyToStore(buf, len)) return Migration::LegacyInvalid;

  switch (b.present()) {
    case Io::Ok:
      // Already imported (power cut before cleanup): finish only if identical.
      if (!b.storedEquals(buf, len)) return Migration::Conflict;
      return b.removeLegacy() ? Migration::CleanedUp : Migration::Pending;
    case Io::Missing:
      if (!b.setBlob(buf, len)) return Migration::Pending;
      return b.removeLegacy() ? Migration::Imported : Migration::Pending;
    case Io::Error:
    default:
      return Migration::Pending;
  }
}

}  // namespace recon::totp
