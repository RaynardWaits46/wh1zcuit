#include <gtest/gtest.h>

#include <cstring>
#include <vector>

#include "activities/apps/recon/TotpStore.h"

using namespace recon::totp;
using recon::Io;

namespace {

std::vector<uint8_t> record(const char* name, const char* secret, uint8_t digits = 6, uint8_t period = 30) {
  std::vector<uint8_t> r(RECORD, 0);
  strncpy(reinterpret_cast<char*>(r.data()), name, NAME_CAP - 1);
  strncpy(reinterpret_cast<char*>(r.data() + NAME_CAP), secret, SECRET_CAP - 1);
  r[NAME_CAP + SECRET_CAP] = digits;
  r[NAME_CAP + SECRET_CAP + 1] = period;
  return r;
}

std::vector<uint8_t> storeOf(const std::vector<std::vector<uint8_t>>& recs) {
  std::vector<uint8_t> s(HEADER, 0);
  writeHeader(s.data(), static_cast<int>(recs.size()));
  for (const auto& r : recs) s.insert(s.end(), r.begin(), r.end());
  return s;
}

std::vector<uint8_t> legacyOf(const std::vector<std::vector<uint8_t>>& recs) {
  const int32_t n = static_cast<int32_t>(recs.size());
  std::vector<uint8_t> s(4);
  memcpy(s.data(), &n, 4);  // little-endian on both host and ESP32
  for (const auto& r : recs) s.insert(s.end(), r.begin(), r.end());
  return s;
}

class FakeBackend : public Backend {
 public:
  bool stored = false;
  std::vector<uint8_t> blob;
  bool legacyPresent = false;
  std::vector<uint8_t> legacy;
  bool readError = false, writeFails = false, presentError = false, cardReadable = true, legacyRemoveFails = false;

  Io getBlob(uint8_t* buf, size_t& len) override {
    if (readError) return Io::Error;
    if (!stored) return Io::Missing;
    if (blob.size() > len) return Io::Error;
    memcpy(buf, blob.data(), blob.size());
    len = blob.size();
    return Io::Ok;
  }
  bool setBlob(const uint8_t* buf, size_t len) override {
    if (writeFails) return false;
    blob.assign(buf, buf + len);
    stored = true;
    return true;
  }
  Io present() override {
    if (presentError) return Io::Error;
    return stored ? Io::Ok : Io::Missing;
  }
  bool storedEquals(const uint8_t* buf, size_t len) override {
    return stored && blob.size() == len && memcmp(blob.data(), buf, len) == 0;
  }
  Io readLegacy(uint8_t* buf, size_t& len) override {
    if (!cardReadable) return Io::Error;
    if (!legacyPresent) return Io::Missing;
    const size_t n = std::min(len, legacy.size());
    if (n) memcpy(buf, legacy.data(), n);
    len = n;
    return Io::Ok;
  }
  bool removeLegacy() override {
    if (!cardReadable || legacyRemoveFails) return false;
    legacyPresent = false;
    return true;
  }
};

const auto kGood = record("GitHub", "JBSWY3DPEHPK3PXP");
const auto kOther = record("Mail", "KRSXG5DSNFXGO===");

}  // namespace

TEST(TotpStore, ValidStoreRoundTrips) {
  const auto s = storeOf({kGood, kOther});
  int n = 0;
  EXPECT_TRUE(validStore(s.data(), s.size(), n));
  EXPECT_EQ(n, 2);
}

TEST(TotpStore, RejectsTruncatedOversizedAndInvalidStores) {
  auto s = storeOf({kGood, kOther});
  int n = 0;
  EXPECT_FALSE(validStore(s.data(), s.size() - 1, n));
  s.push_back(0);
  EXPECT_FALSE(validStore(s.data(), s.size(), n));
  auto bad = storeOf({kGood, record("x", "not base32!")});
  EXPECT_FALSE(validStore(bad.data(), bad.size(), n));
  auto version = storeOf({kGood});
  version[1] = 9;
  EXPECT_FALSE(validStore(version.data(), version.size(), n));
}

// --- P2: unreadable must never look like an empty, writable list ---

TEST(TotpStore, NewOnlyWhenVerifiablyEmpty) {
  FakeBackend b;
  std::vector<uint8_t> buf(STORE_MAX);
  size_t len = 0;
  int n = 0;
  EXPECT_EQ(load(b, buf.data(), len, n), Load::New);

  b.readError = true;
  EXPECT_EQ(load(b, buf.data(), len, n), Load::Unreadable);
  b.readError = false;

  b.stored = true;
  b.blob = storeOf({kGood});
  b.blob[HEADER + 97] = 0;  // digits 0: invalid record
  EXPECT_EQ(load(b, buf.data(), len, n), Load::Unreadable);

  b.blob = storeOf({kGood, kOther});
  EXPECT_EQ(load(b, buf.data(), len, n), Load::Ready);
  EXPECT_EQ(n, 2);
}

TEST(TotpStore, UnfinishedImportBlocksChanges) {
  FakeBackend b;
  b.legacyPresent = true;
  b.legacy = legacyOf({kGood});
  std::vector<uint8_t> buf(STORE_MAX);
  size_t len = 0;
  int n = 0;
  EXPECT_EQ(load(b, buf.data(), len, n), Load::Unreadable);
  b.legacyPresent = false;
  b.cardReadable = false;  // can't tell whether a card copy exists
  EXPECT_EQ(load(b, buf.data(), len, n), Load::Unreadable);
}

// --- P1/P2: migration ---

TEST(TotpStore, ImportsLegacyAndStoresIdenticalBytes) {
  FakeBackend b;
  b.legacyPresent = true;
  b.legacy = legacyOf({kGood, kOther});
  std::vector<uint8_t> buf(STORE_MAX + 1);
  EXPECT_EQ(migrate(b, buf.data()), Migration::Imported);
  EXPECT_FALSE(b.legacyPresent);
  EXPECT_EQ(b.blob, storeOf({kGood, kOther}));
}

TEST(TotpStore, FailedSaveLeavesTheCardCopy) {
  FakeBackend b;
  b.legacyPresent = true;
  b.legacy = legacyOf({kGood});
  b.writeFails = true;
  std::vector<uint8_t> buf(STORE_MAX + 1);
  EXPECT_EQ(migrate(b, buf.data()), Migration::Pending);
  EXPECT_TRUE(b.legacyPresent);
  EXPECT_FALSE(b.stored);
}

TEST(TotpStore, PowerCutAfterImportIsCleanedUpNextBoot) {
  FakeBackend b;
  b.legacyPresent = true;
  b.legacy = legacyOf({kGood});
  b.legacyRemoveFails = true;
  std::vector<uint8_t> buf(STORE_MAX + 1);
  EXPECT_EQ(migrate(b, buf.data()), Migration::Pending);
  b.legacyRemoveFails = false;
  EXPECT_EQ(migrate(b, buf.data()), Migration::CleanedUp);
  EXPECT_FALSE(b.legacyPresent);
}

TEST(TotpStore, DifferentStoredAccountsBlockCleanup) {
  FakeBackend b;
  b.stored = true;
  b.blob = storeOf({kOther});
  b.legacyPresent = true;
  b.legacy = legacyOf({kGood});
  std::vector<uint8_t> buf(STORE_MAX + 1);
  EXPECT_EQ(migrate(b, buf.data()), Migration::Conflict);
  EXPECT_TRUE(b.legacyPresent);
  EXPECT_EQ(b.blob, storeOf({kOther}));
}

TEST(TotpStore, MalformedLegacyIsNotImported) {
  FakeBackend b;
  b.legacyPresent = true;
  b.legacy = legacyOf({kGood, kOther});
  b.legacy.pop_back();  // truncated
  std::vector<uint8_t> buf(STORE_MAX + 1);
  EXPECT_EQ(migrate(b, buf.data()), Migration::LegacyInvalid);
  b.legacy = legacyOf({kGood});
  b.legacy[0] = 5;  // claims 5 records, holds 1
  EXPECT_EQ(migrate(b, buf.data()), Migration::LegacyInvalid);
  EXPECT_FALSE(b.stored);
  EXPECT_TRUE(b.legacyPresent);
}

TEST(TotpStore, UnknownStoreStateDefersImport) {
  FakeBackend b;
  b.legacyPresent = true;
  b.legacy = legacyOf({kGood});
  b.presentError = true;
  std::vector<uint8_t> buf(STORE_MAX + 1);
  EXPECT_EQ(migrate(b, buf.data()), Migration::Pending);
  EXPECT_FALSE(b.stored);
  EXPECT_TRUE(b.legacyPresent);
}
