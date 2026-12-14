#pragma once

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>

// Pure, native-testable decision logic for the PIN Security tile. The activity
// (SecurityPinActivity) owns all hardware/SD/crypto and the session-unlock
// state; these helpers only interpret the stored flags byte and the fail
// counter, so they can be unit-tested without the firmware.
namespace recon::pinlock {

// Bits in the stored config flags byte.
inline constexpr uint8_t FLAG_PIN_ENABLED = 0x01;
inline constexpr uint8_t FLAG_DURESS_SET = 0x02;
inline constexpr uint8_t FLAG_AUTO_WIPE = 0x04;

inline constexpr int MAX_FAILS = 5;

inline bool pinEnabled(uint8_t flags) { return (flags & FLAG_PIN_ENABLED) != 0; }
inline bool duressSet(uint8_t flags) { return (flags & FLAG_DURESS_SET) != 0; }
inline bool autoWipe(uint8_t flags) { return (flags & FLAG_AUTO_WIPE) != 0; }

// True when the next wrong attempt should trigger a data wipe: auto-wipe is on
// and the fail count has reached the limit.
inline bool shouldWipeOnFail(int failCount, uint8_t flags, int maxFails = MAX_FAILS) {
  return autoWipe(flags) && failCount >= maxFails;
}

// Stored PIN record. Version byte, flags byte, then the PIN and duress hashes.
// The legacy SD file (/security/pin.dat) is the same layout without the
// version byte.
inline constexpr uint8_t RECORD_VERSION = 1;
inline constexpr size_t RECORD_SIZE = 2 + 32 + 32;
inline constexpr size_t LEGACY_SIZE = 1 + 32 + 32;
inline constexpr uint8_t KNOWN_FLAGS = FLAG_PIN_ENABLED | FLAG_DURESS_SET | FLAG_AUTO_WIPE;

struct Record {
  uint8_t flags = 0;
  uint8_t pinHash[32] = {};
  uint8_t duressHash[32] = {};
};

// Zeroes a record in place (memset on a type with member initializers trips
// -Wclass-memaccess).
inline void clear(Record& r) {
  r.flags = 0;
  memset(r.pinHash, 0, sizeof(r.pinHash));
  memset(r.duressHash, 0, sizeof(r.duressHash));
}

// Not constant-time, and doesn't need to be: it only checks that a stored
// hash field was filled in, never compares against an entered PIN.
inline bool allZero(const uint8_t* p, size_t n) {
  return std::all_of(p, p + n, [](uint8_t b) { return b == 0; });
}

// Accepts only a complete, self-consistent record: unknown flag bits, a set
// flag without its hash, or duress/auto-wipe without a PIN are all rejected.
inline bool parseFlagsAndHashes(const uint8_t* body, Record& out) {
  const uint8_t flags = body[0];
  if (flags & static_cast<uint8_t>(~KNOWN_FLAGS)) return false;
  if (!pinEnabled(flags) && flags != 0) return false;
  if (pinEnabled(flags) && allZero(body + 1, 32)) return false;
  if (duressSet(flags) && allZero(body + 33, 32)) return false;
  out.flags = flags;
  memcpy(out.pinHash, body + 1, 32);
  memcpy(out.duressHash, body + 33, 32);
  return true;
}

inline bool parseRecord(const uint8_t* buf, size_t len, Record& out) {
  return len == RECORD_SIZE && buf[0] == RECORD_VERSION && parseFlagsAndHashes(buf + 1, out);
}

inline bool parseLegacy(const uint8_t* buf, size_t len, Record& out) {
  return len == LEGACY_SIZE && parseFlagsAndHashes(buf, out);
}

inline void encodeRecord(const Record& r, uint8_t out[RECORD_SIZE]) {
  out[0] = RECORD_VERSION;
  out[1] = r.flags;
  memcpy(out + 2, r.pinHash, 32);
  memcpy(out + 34, r.duressHash, 32);
}

// The gate checks the normal PIN first, so a duress PIN equal to it could
// never trigger: entering it would just open the menu with the data intact.
// Reject the collision in both directions before saving.
inline bool collides(const Record& r, bool settingDuress, const uint8_t newHash[32]) {
  if (settingDuress) return pinEnabled(r.flags) && memcmp(newHash, r.pinHash, 32) == 0;
  return duressSet(r.flags) && memcmp(newHash, r.duressHash, 32) == 0;
}

// An existing record saved before the check above (fixable: clear the duress PIN, then set a new one).
inline bool hasCollision(const Record& r) {
  return pinEnabled(r.flags) && duressSet(r.flags) && memcmp(r.pinHash, r.duressHash, 32) == 0;
}

// How the stored record read went.
enum class Stored { Found, Missing, Unreadable };

// Whether the tool menu must go through the PIN gate. Fails closed: an
// unreadable or corrupt record, or an unfinished wipe, keeps the gate up.
// Only a record that is definitely absent, or present with the PIN off,
// lets the menu open without a prompt.
inline bool gateRequired(Stored stored, uint8_t flags, bool pendingWipe) {
  if (pendingWipe) return true;
  if (stored == Stored::Unreadable) return true;
  if (stored == Stored::Missing) return false;
  return pinEnabled(flags);
}

}  // namespace recon::pinlock
