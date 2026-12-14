#include <gtest/gtest.h>

#include <array>
#include <cstring>

#include "activities/apps/recon/NvsGuard.h"
#include "activities/apps/recon/SecurityPin.h"

namespace {
using namespace recon::pinlock;
}  // namespace

TEST(PinLock, FlagDecoding) {
  EXPECT_FALSE(pinEnabled(0));
  EXPECT_TRUE(pinEnabled(FLAG_PIN_ENABLED));
  EXPECT_TRUE(pinEnabled(FLAG_PIN_ENABLED | FLAG_DURESS_SET | FLAG_AUTO_WIPE));
  EXPECT_FALSE(duressSet(FLAG_PIN_ENABLED));
  EXPECT_TRUE(duressSet(FLAG_DURESS_SET));
  EXPECT_FALSE(autoWipe(FLAG_PIN_ENABLED | FLAG_DURESS_SET));
  EXPECT_TRUE(autoWipe(FLAG_AUTO_WIPE));
}

TEST(PinLock, WipeOnFailRequiresAutoWipeAndLimit) {
  // auto-wipe off: never wipes regardless of fails
  EXPECT_FALSE(shouldWipeOnFail(5, FLAG_PIN_ENABLED));
  EXPECT_FALSE(shouldWipeOnFail(99, FLAG_PIN_ENABLED | FLAG_DURESS_SET));
  // auto-wipe on: wipes only at/after the limit
  EXPECT_FALSE(shouldWipeOnFail(4, FLAG_AUTO_WIPE));
  EXPECT_TRUE(shouldWipeOnFail(5, FLAG_AUTO_WIPE));
  EXPECT_TRUE(shouldWipeOnFail(6, FLAG_AUTO_WIPE));
}

namespace {
std::array<uint8_t, RECORD_SIZE> makeRecord(uint8_t flags, uint8_t pinByte, uint8_t duressByte) {
  std::array<uint8_t, RECORD_SIZE> b{};
  b[0] = RECORD_VERSION;
  b[1] = flags;
  memset(b.data() + 2, pinByte, 32);
  memset(b.data() + 34, duressByte, 32);
  return b;
}
}  // namespace

TEST(PinLock, RecordRoundTrips) {
  Record in;
  in.flags = FLAG_PIN_ENABLED | FLAG_DURESS_SET;
  memset(in.pinHash, 0xAA, 32);
  memset(in.duressHash, 0xBB, 32);
  uint8_t buf[RECORD_SIZE];
  encodeRecord(in, buf);
  Record out;
  ASSERT_TRUE(parseRecord(buf, sizeof(buf), out));
  EXPECT_EQ(out.flags, in.flags);
  EXPECT_EQ(memcmp(out.pinHash, in.pinHash, 32), 0);
  EXPECT_EQ(memcmp(out.duressHash, in.duressHash, 32), 0);
}

TEST(PinLock, RejectsIncompleteOrInconsistentRecords) {
  Record out;
  auto good = makeRecord(FLAG_PIN_ENABLED, 0x11, 0);
  EXPECT_TRUE(parseRecord(good.data(), good.size(), out));
  EXPECT_FALSE(parseRecord(good.data(), good.size() - 1, out));  // truncated
  auto badVersion = good;
  badVersion[0] = 0;
  EXPECT_FALSE(parseRecord(badVersion.data(), badVersion.size(), out));
  auto unknownFlag = makeRecord(FLAG_PIN_ENABLED | 0x80, 0x11, 0);
  EXPECT_FALSE(parseRecord(unknownFlag.data(), unknownFlag.size(), out));
  auto noHash = makeRecord(FLAG_PIN_ENABLED, 0, 0);  // PIN on, hash missing
  EXPECT_FALSE(parseRecord(noHash.data(), noHash.size(), out));
  auto duressNoHash = makeRecord(FLAG_PIN_ENABLED | FLAG_DURESS_SET, 0x11, 0);
  EXPECT_FALSE(parseRecord(duressNoHash.data(), duressNoHash.size(), out));
  auto wipeWithoutPin = makeRecord(FLAG_AUTO_WIPE, 0, 0);
  EXPECT_FALSE(parseRecord(wipeWithoutPin.data(), wipeWithoutPin.size(), out));
}

TEST(PinLock, LegacyFileImportsOnlyWhenExact) {
  auto rec = makeRecord(FLAG_PIN_ENABLED, 0x22, 0);
  Record out;
  EXPECT_TRUE(parseLegacy(rec.data() + 1, LEGACY_SIZE, out));
  EXPECT_EQ(out.flags, FLAG_PIN_ENABLED);
  EXPECT_FALSE(parseLegacy(rec.data() + 1, LEGACY_SIZE - 1, out));  // short file
  EXPECT_FALSE(parseLegacy(rec.data(), LEGACY_SIZE + 1, out));      // oversized file
}

TEST(PinLock, GateFailsClosed) {
  // Card state no longer matters: only the internal record and the wipe marker.
  EXPECT_FALSE(gateRequired(Stored::Missing, 0, false));              // never enrolled
  EXPECT_TRUE(gateRequired(Stored::Found, FLAG_PIN_ENABLED, false));  // enrolled
  EXPECT_FALSE(gateRequired(Stored::Found, 0, false));                // enrolled then turned off
  EXPECT_TRUE(gateRequired(Stored::Unreadable, 0, false));            // corrupt or unreadable
  EXPECT_TRUE(gateRequired(Stored::Missing, 0, true));                // wipe still pending
  EXPECT_TRUE(gateRequired(Stored::Found, FLAG_PIN_ENABLED, true));
}

TEST(PinLock, DuressAndNormalPinMustDiffer) {
  Record r;
  r.flags = FLAG_PIN_ENABLED;
  memset(r.pinHash, 0x11, 32);
  uint8_t same[32], other[32];
  memset(same, 0x11, 32);
  memset(other, 0x22, 32);
  EXPECT_TRUE(collides(r, /*settingDuress=*/true, same));  // duress equal to the PIN
  EXPECT_FALSE(collides(r, true, other));

  r.flags |= FLAG_DURESS_SET;
  memcpy(r.duressHash, other, 32);
  EXPECT_TRUE(collides(r, /*settingDuress=*/false, other));  // new PIN equal to the duress PIN
  EXPECT_FALSE(collides(r, false, same));                    // re-setting the same PIN is fine

  Record noPin;
  EXPECT_FALSE(collides(noPin, true, same));  // nothing to collide with yet

  EXPECT_FALSE(hasCollision(r));
  memcpy(r.duressHash, same, 32);
  EXPECT_TRUE(hasCollision(r));  // an older record saved before the check
}

TEST(PinLock, OnlyAWholeNvsEraseIsRefused) {
  using recon::nvsguard::isWholeNvsErase;
  constexpr size_t nvsSize = 0x5000;
  EXPECT_TRUE(isWholeNvsErase(true, 0, nvsSize, nvsSize));       // Arduino's boot-time format, nvs_flash_erase()
  EXPECT_FALSE(isWholeNvsErase(true, 0, 0x1000, nvsSize));       // NVS reclaiming its first page
  EXPECT_FALSE(isWholeNvsErase(true, 0x4000, 0x1000, nvsSize));  // any later page
  EXPECT_FALSE(isWholeNvsErase(false, 0, 0x640000, 0x640000));   // an app slot during an SD firmware update
}
