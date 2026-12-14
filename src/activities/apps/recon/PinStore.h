#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>

#include "DeviceStore.h"
#include "SecurityPin.h"

// PIN storage state machine: enrollment record, failed-attempt counter,
// duress/auto-wipe marker, and the one-time move off the SD card. All I/O goes
// through Backend, so every storage fault can be injected in host tests.
//
// Rules this file enforces:
//   - A read error never authorizes deletion. Only a well-formed marker
//     (version 1 plus a token) may resume a wipe; anything else locks.
//   - A wipe is bound to the card it started on: a random token is written to
//     that card before the marker, and folders are deleted only on a card
//     carrying the same token. Another card is left untouched.
//   - Nothing is deleted until both the card token and the marker read back.
//   - Enrollment (record and counter) is erased last, only after every other
//     cleanup step is verified, so an interrupted wipe stays locked.
//   - Counter I/O errors lock the gate, and are checked before the auto-wipe
//     threshold, so a failed save can never trigger a wipe.
//   - A legacy PIN file that is present but not yet imported keeps the gate up.
namespace recon::pinlock {

using recon::Io;

class Backend {
 public:
  virtual ~Backend() = default;
  // Internal flash (NVS).
  virtual Io getBlob(const char* key, uint8_t* buf, size_t& len) = 0;
  // True only when the committed value was read back and matched byte for byte.
  virtual bool setBlob(const char* key, const uint8_t* buf, size_t len) = 0;
  virtual Io getU8(const char* key, uint8_t& value) = 0;
  virtual bool setU8(const char* key, uint8_t value) = 0;
  // True when the key is verifiably absent afterwards.
  virtual bool erase(const char* key) = 0;
  // Other tool data.
  virtual bool eraseTotp() = 0;
  // Top-level folder name (no slash). True only when verifiably gone.
  virtual bool removeTree(const char* dirName) = 0;
  // Wipe binding: a random token, and a copy of it on the card.
  virtual bool randomToken(uint8_t* out, size_t len) = 0;
  // True only when written and read back exactly.
  virtual bool writeCardToken(const uint8_t* token, size_t len) = 0;
  // Ok with len bytes, Missing when verifiably absent, Error otherwise.
  virtual Io readCardToken(uint8_t* buf, size_t& len) = 0;
  virtual bool removeCardToken() = 0;
  // Legacy /security/pin.dat. Missing only when the card is readable and the
  // file isn't there; Error when it can't be read.
  virtual Io readLegacy(uint8_t* buf, size_t& len) = 0;
  // Removes the file, then its folder only if empty. True when the file is gone.
  virtual bool removeLegacy() = 0;
};

inline constexpr char KEY_RECORD[] = "record";
inline constexpr char KEY_FAILS[] = "fails";
inline constexpr char KEY_WIPE[] = "wipejob";
inline constexpr const char* WIPE_DIRS[] = {"recon", "vault", "totp", "security"};
inline constexpr char CARD_TOKEN_FILE[] = ".wh1zw1t-wipe";
inline constexpr size_t TOKEN_SIZE = 16;
inline constexpr uint8_t MARKER_VERSION = 1;
inline constexpr size_t MARKER_SIZE = 1 + TOKEN_SIZE;

enum class Marker { Clear, Pending, Unreadable };

// Pending only for exactly MARKER_SIZE bytes starting with MARKER_VERSION.
// Any other stored value is Unreadable: it locks, and authorizes nothing.
inline Marker readMarker(Backend& b, uint8_t token[TOKEN_SIZE]) {
  uint8_t buf[MARKER_SIZE + 1] = {};
  size_t len = sizeof(buf);
  Marker m = Marker::Unreadable;
  const Io r = b.getBlob(KEY_WIPE, buf, len);
  if (r == Io::Missing) {
    m = Marker::Clear;
  } else if (r == Io::Ok && len == MARKER_SIZE && buf[0] == MARKER_VERSION) {
    memcpy(token, buf + 1, TOKEN_SIZE);
    m = Marker::Pending;
  }
  memset(buf, 0, sizeof(buf));
  return m;
}

inline Marker readMarker(Backend& b) {
  uint8_t token[TOKEN_SIZE];
  const Marker m = readMarker(b, token);
  memset(token, 0, sizeof(token));
  return m;
}

struct State {
  Stored stored = Stored::Missing;
  Record rec;
  bool fromLegacy = false;  // rec came from the card; import not finished yet
  Marker marker = Marker::Clear;
  bool failsReadable = true;
  int fails = 0;
};

inline State load(Backend& b) {
  State s;
  s.marker = readMarker(b);

  uint8_t buf[RECORD_SIZE + 1];
  size_t len = sizeof(buf);
  const Io rec = b.getBlob(KEY_RECORD, buf, len);
  if (rec == Io::Ok) {
    s.stored = parseRecord(buf, len, s.rec) ? Stored::Found : Stored::Unreadable;
  } else if (rec == Io::Error) {
    s.stored = Stored::Unreadable;
  } else {
    // Nothing in internal flash. A legacy file still on the card decides until
    // its import finishes; one that can't be read or parsed keeps the gate up.
    len = LEGACY_SIZE + 1;
    const Io legacy = b.readLegacy(buf, len);
    if (legacy == Io::Ok) {
      if (parseLegacy(buf, len, s.rec)) {
        s.stored = Stored::Found;
        s.fromLegacy = true;
      } else {
        s.stored = Stored::Unreadable;
      }
    } else if (legacy == Io::Error) {
      s.stored = Stored::Unreadable;
    }
  }
  memset(buf, 0, sizeof(buf));

  uint8_t fails = 0;
  switch (b.getU8(KEY_FAILS, fails)) {
    case Io::Ok:
      s.fails = fails;
      break;
    case Io::Missing:
      s.fails = 0;
      break;
    case Io::Error:
    default:
      s.failsReadable = false;
      break;
  }
  if (s.stored == Stored::Unreadable) clear(s.rec);
  return s;
}

// Whether the tool menu must go through the gate at all.
inline bool gateRequired(const State& s) {
  if (s.marker != Marker::Clear) return true;
  if (!s.failsReadable) return true;
  return gateRequired(s.stored, s.rec.flags, false);
}

// What the gate may do with this state.
enum class GateAction {
  Open,          // no PIN: open the menu
  ResumeWipe,    // a confirmed wipe is unfinished: finish it first
  StorageError,  // locked; storage must be readable before any attempt
  Prompt,        // ask for the PIN
};

inline GateAction gateAction(const State& s) {
  if (s.marker == Marker::Pending) return GateAction::ResumeWipe;
  if (s.marker == Marker::Unreadable || !s.failsReadable || s.stored == Stored::Unreadable) {
    return GateAction::StorageError;
  }
  return pinEnabled(s.rec.flags) && s.stored == Stored::Found ? GateAction::Prompt : GateAction::Open;
}

// Records one wrong attempt. False when the new count couldn't be stored and
// read back: the caller must stop accepting attempts for this session.
inline bool recordFailure(Backend& b, State& s) {
  s.fails++;
  const uint8_t stored = s.fails > 255 ? 255 : static_cast<uint8_t>(s.fails);
  uint8_t back = 0;
  return b.setU8(KEY_FAILS, stored) && b.getU8(KEY_FAILS, back) == Io::Ok && back == stored;
}

// Clears the counter after a correct PIN. Failure is harmless: the next
// session starts from the stored (higher) count.
inline void clearFailures(Backend& b, State& s) {
  s.fails = 0;
  b.erase(KEY_FAILS);
}

enum class WrongPin {
  Retry,          // counted; ask again
  StorageLocked,  // the count couldn't be stored: no more attempts, no wipe
  Wipe,           // counted, and auto-wipe's threshold is reached
};

// The storage check comes first: an attempt that couldn't be recorded never
// counts toward the auto-wipe threshold.
inline WrongPin onWrongPin(Backend& b, State& s, uint8_t flags) {
  if (!recordFailure(b, s)) return WrongPin::StorageLocked;
  return shouldWipeOnFail(s.fails, flags) ? WrongPin::Wipe : WrongPin::Retry;
}

inline bool saveRecord(Backend& b, const Record& r) {
  uint8_t buf[RECORD_SIZE];
  encodeRecord(r, buf);
  const bool ok = b.setBlob(KEY_RECORD, buf, sizeof(buf));
  memset(buf, 0, sizeof(buf));
  return ok;
}

enum class WipeResult {
  Done,        // everything verifiably gone; menu may open empty
  NotStarted,  // couldn't bind or record the wipe; nothing was deleted
  Incomplete,  // started; something remains. Locked, resumed next time
  WrongCard,   // started on another card; this one is untouched. Locked
};

// Runs the deletions for a wipe bound to `token`. Shared by start and resume.
inline WipeResult finishWipe(Backend& b, const uint8_t token[TOKEN_SIZE]) {
  uint8_t onCard[TOKEN_SIZE + 1] = {};
  size_t len = sizeof(onCard);
  const Io t = b.readCardToken(onCard, len);
  const bool match = t == Io::Ok && len == TOKEN_SIZE && memcmp(onCard, token, TOKEN_SIZE) == 0;
  memset(onCard, 0, sizeof(onCard));
  if (t == Io::Error) return WipeResult::Incomplete;
  // The token leaves the original card only after the marker is erased, so a
  // pending marker without a matching token means this is a different card.
  if (!match) return WipeResult::WrongCard;

  bool ok = b.eraseTotp();
  for (const char* dir : WIPE_DIRS) ok = b.removeTree(dir) && ok;
  if (!ok) return WipeResult::Incomplete;
  // Enrollment goes last, then the marker, then the card token. A leftover
  // token file after the marker is gone is harmless.
  if (!b.erase(KEY_FAILS) || !b.erase(KEY_RECORD) || !b.erase(KEY_WIPE)) return WipeResult::Incomplete;
  b.removeCardToken();
  return WipeResult::Done;
}

// Starts a duress or auto-wipe on the inserted card.
inline WipeResult startWipe(Backend& b) {
  uint8_t marker[MARKER_SIZE] = {MARKER_VERSION};
  uint8_t* token = marker + 1;
  if (!b.randomToken(token, TOKEN_SIZE)) return WipeResult::NotStarted;
  // Card first: a marker must never exist without its card copy, or the wipe
  // could never resume. If the marker then fails, take the card copy back.
  if (!b.writeCardToken(token, TOKEN_SIZE)) {
    memset(marker, 0, sizeof(marker));
    return WipeResult::NotStarted;
  }
  if (!b.setBlob(KEY_WIPE, marker, sizeof(marker))) {
    // The commit may have landed even though the readback failed. Take the
    // card token back only if the marker is verifiably absent; otherwise keep
    // it, so a marker that did land can still resume on this card. A token
    // with no marker is harmless.
    if (readMarker(b) == Marker::Clear) b.removeCardToken();
    memset(marker, 0, sizeof(marker));
    return WipeResult::NotStarted;
  }
  const WipeResult r = finishWipe(b, token);
  memset(marker, 0, sizeof(marker));
  return r;
}

// Resumes an unfinished wipe, if a well-formed marker says there is one.
inline WipeResult resumeWipe(Backend& b) {
  uint8_t token[TOKEN_SIZE];
  const Marker m = readMarker(b, token);
  WipeResult r = WipeResult::Incomplete;  // Unreadable: lock, touch nothing
  if (m == Marker::Clear) {
    r = WipeResult::Done;
  } else if (m == Marker::Pending) {
    r = finishWipe(b, token);
  }
  memset(token, 0, sizeof(token));
  return r;
}

// What the same gate session may do after a wipe that didn't finish. The PIN
// hashes loaded at gate entry are still in memory, so re-prompting is safe only
// when the marker verifiably reads Clear (nothing was recorded or deleted).
// Pending goes straight to wipe recovery; Unreadable locks the session with no
// further attempts, the same as an unreadable marker at gate entry.
enum class AfterWipe { Prompt, Resume, Locked };

inline AfterWipe afterUnfinishedWipe(Backend& b) {
  switch (readMarker(b)) {
    case Marker::Clear:
      return AfterWipe::Prompt;
    case Marker::Pending:
      return AfterWipe::Resume;
    case Marker::Unreadable:
    default:
      return AfterWipe::Locked;
  }
}

// Boot-time migrations read and delete card files, so they run only when no
// wipe is pending or unreadable: a pending wipe means the inserted card may
// not be the one it belongs to, and nothing on it may change until the wipe
// check has matched its token.
inline bool migrationAllowed(Backend& b) { return readMarker(b) == Marker::Clear; }

enum class Migration {
  NoLegacy,       // nothing on the card
  Imported,       // stored internally and removed from the card
  CleanedUp,      // already stored internally; leftover card copy removed
  Pending,        // card copy still there; retried next boot
  Conflict,       // card copy differs from the stored record; left alone
  LegacyInvalid,  // card copy unreadable or malformed; gate stays locked
};

inline Migration migrate(Backend& b) {
  uint8_t buf[LEGACY_SIZE + 1];
  size_t len = sizeof(buf);
  const Io legacy = b.readLegacy(buf, len);
  if (legacy == Io::Missing) return Migration::NoLegacy;
  Record fromCard;
  const bool parsed = legacy == Io::Ok && parseLegacy(buf, len, fromCard);
  memset(buf, 0, sizeof(buf));
  if (!parsed) return Migration::LegacyInvalid;

  uint8_t cur[RECORD_SIZE + 1];
  size_t curLen = sizeof(cur);
  const Io stored = b.getBlob(KEY_RECORD, cur, curLen);
  Migration result = Migration::Pending;
  if (stored == Io::Ok) {
    // Already imported (power cut before the card cleanup): finish cleanup
    // only if the stored record is exactly the card's.
    uint8_t expect[RECORD_SIZE];
    encodeRecord(fromCard, expect);
    const bool same = curLen == RECORD_SIZE && memcmp(cur, expect, RECORD_SIZE) == 0;
    memset(expect, 0, sizeof(expect));
    if (!same) {
      result = Migration::Conflict;
    } else {
      result = b.removeLegacy() ? Migration::CleanedUp : Migration::Pending;
    }
  } else if (stored == Io::Missing) {
    // A disabled legacy PIN (flags 0) has nothing to import.
    const bool saved = fromCard.flags == 0 || saveRecord(b, fromCard);
    if (saved) result = b.removeLegacy() ? Migration::Imported : Migration::Pending;
  }
  memset(cur, 0, sizeof(cur));
  clear(fromCard);
  return result;
}

// The boot sequence: the wipe check first, then any other store's migration
// (the TOTP import), then the PIN's. Returns false, touching nothing, while a
// wipe is pending or unreadable.
template <class MigrateOthers>
inline bool migrateOnBoot(Backend& b, MigrateOthers&& migrateOthers, Migration& pinResult) {
  if (!migrationAllowed(b)) return false;
  migrateOthers();
  pinResult = migrate(b);
  return true;
}

}  // namespace recon::pinlock
