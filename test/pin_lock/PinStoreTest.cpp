#include <gtest/gtest.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <set>
#include <string>
#include <vector>

#include "activities/apps/recon/PinStore.h"
#include "activities/apps/recon/TotpStore.h"

using namespace recon::pinlock;
using recon::Io;

namespace {

// One physical SD card.
struct Card {
  std::set<std::string> dirs{"recon", "vault", "totp", "security"};
  std::vector<uint8_t> token;  // empty: no token file
  std::vector<uint8_t> legacy;
  bool legacyPresent = false;
  std::vector<uint8_t> totpLegacy;  // /totp/totp.dat
  bool totpLegacyPresent = false;
  bool readable = true;
  std::set<std::string> unreadableEntries;  // root lists, but these entries can't be read
  std::set<std::string> removeFails;        // deleting these folders fails
  int deletes = 0;
};

// Internal flash plus whichever card is inserted, with a switch for every fault.
class FakeBackend : public Backend {
 public:
  std::map<std::string, std::vector<uint8_t>> blobs;
  std::map<std::string, uint8_t> u8s;
  bool totpStored = true;
  Card ownCard;
  Card* card = &ownCard;

  std::set<std::string> readErrors;
  std::set<std::string> writeFails;
  std::set<std::string> eraseFails;
  bool eraseTotpFails = false;
  bool legacyRemoveFails = false;
  bool tokenWriteFails = false;
  bool randomFails = false;
  std::set<std::string> commitThenFailOnce;  // setBlob stores the value but reports failure once
  int nvsDeletes = 0;
  uint8_t nextToken = 0x40;

  Io getBlob(const char* key, uint8_t* buf, size_t& len) override {
    if (readErrors.count(key)) return Io::Error;
    auto it = blobs.find(key);
    if (it == blobs.end()) return Io::Missing;
    if (it->second.size() > len) return Io::Error;
    memcpy(buf, it->second.data(), it->second.size());
    len = it->second.size();
    return Io::Ok;
  }
  bool setBlob(const char* key, const uint8_t* buf, size_t len) override {
    if (writeFails.count(key)) return false;
    blobs[key].assign(buf, buf + len);
    if (commitThenFailOnce.erase(key)) return false;  // committed; readback failed
    return true;
  }
  Io getU8(const char* key, uint8_t& value) override {
    if (readErrors.count(key)) return Io::Error;
    auto it = u8s.find(key);
    if (it == u8s.end()) return Io::Missing;
    value = it->second;
    return Io::Ok;
  }
  bool setU8(const char* key, uint8_t value) override {
    if (writeFails.count(key)) return false;
    u8s[key] = value;
    return true;
  }
  bool erase(const char* key) override {
    if (eraseFails.count(key)) return false;
    nvsDeletes += static_cast<int>(blobs.erase(key) + u8s.erase(key));
    return true;
  }
  bool eraseTotp() override {
    if (eraseTotpFails) return false;
    if (totpStored) nvsDeletes++;
    totpStored = false;
    return true;
  }
  bool removeTree(const char* dirName) override {
    if (!card->readable || card->unreadableEntries.count(dirName) || card->removeFails.count(dirName)) return false;
    if (card->dirs.erase(dirName)) card->deletes++;
    if (std::string(dirName) == "security") card->legacyPresent = false;
    return true;
  }
  bool randomToken(uint8_t* out, size_t len) override {
    if (randomFails) return false;
    memset(out, nextToken++, len);
    return true;
  }
  bool writeCardToken(const uint8_t* token, size_t len) override {
    if (!card->readable || tokenWriteFails) return false;
    card->token.assign(token, token + len);
    return true;
  }
  Io readCardToken(uint8_t* buf, size_t& len) override {
    if (!card->readable) return Io::Error;
    if (card->token.empty()) return Io::Missing;
    const size_t n = std::min(len, card->token.size());
    memcpy(buf, card->token.data(), n);
    len = n;
    return Io::Ok;
  }
  bool removeCardToken() override {
    if (!card->readable) return false;
    card->token.clear();
    return true;
  }
  Io readLegacy(uint8_t* buf, size_t& len) override {
    if (!card->readable || card->unreadableEntries.count("security")) return Io::Error;
    if (!card->legacyPresent) return Io::Missing;
    const size_t n = std::min(len, card->legacy.size());
    memcpy(buf, card->legacy.data(), n);
    len = n;
    return Io::Ok;
  }
  bool removeLegacy() override {
    if (!card->readable || legacyRemoveFails) return false;
    card->legacyPresent = false;
    return true;
  }

  void enroll(uint8_t flags = FLAG_PIN_ENABLED | FLAG_AUTO_WIPE) {
    Record r;
    r.flags = flags;
    memset(r.pinHash, 0x11, 32);
    if (flags & FLAG_DURESS_SET) memset(r.duressHash, 0x22, 32);
    ASSERT_TRUE(saveRecord(*this, r));
  }
  void putLegacy(uint8_t flags, uint8_t pinByte) {
    card->legacy.assign(LEGACY_SIZE, 0);
    card->legacy[0] = flags;
    memset(card->legacy.data() + 1, pinByte, 32);
    card->legacyPresent = true;
  }
  bool enrolled() { return blobs.count(KEY_RECORD) != 0; }
  int deletions() const { return nvsDeletes + card->deletes; }
};

// The authenticator's store on top of the same fake card: internal flash blob
// plus the inserted card's legacy totp.dat.
class FakeTotp : public recon::totp::Backend {
 public:
  explicit FakeTotp(FakeBackend& pin) : pin(pin) {}
  FakeBackend& pin;
  std::vector<uint8_t> blob;
  bool stored = false;
  Io getBlob(uint8_t* buf, size_t& len) override {
    if (!stored) return Io::Missing;
    memcpy(buf, blob.data(), blob.size());
    len = blob.size();
    return Io::Ok;
  }
  bool setBlob(const uint8_t* buf, size_t len) override {
    blob.assign(buf, buf + len);
    stored = true;
    return true;
  }
  Io present() override { return stored ? Io::Ok : Io::Missing; }
  bool storedEquals(const uint8_t* buf, size_t len) override {
    return stored && blob.size() == len && memcmp(blob.data(), buf, len) == 0;
  }
  Io readLegacy(uint8_t* buf, size_t& len) override {
    Card& c = *pin.card;
    if (!c.readable) return Io::Error;
    if (!c.totpLegacyPresent) return Io::Missing;
    const size_t n = std::min(len, c.totpLegacy.size());
    if (n) memcpy(buf, c.totpLegacy.data(), n);
    len = n;
    return Io::Ok;
  }
  bool removeLegacy() override {
    pin.card->totpLegacyPresent = false;
    pin.card->deletes++;
    return true;
  }
};

std::vector<uint8_t> legacyTotpFile() {
  std::vector<uint8_t> f = {1, 0, 0, 0};  // int32 count = 1, little-endian
  std::vector<uint8_t> rec(recon::totp::RECORD, 0);
  strcpy(reinterpret_cast<char*>(rec.data()), "Bank");
  strcpy(reinterpret_cast<char*>(rec.data() + recon::totp::NAME_CAP), "JBSWY3DPEHPK3PXP");
  rec[recon::totp::NAME_CAP + recon::totp::SECRET_CAP] = 6;
  rec[recon::totp::NAME_CAP + recon::totp::SECRET_CAP + 1] = 30;
  f.insert(f.end(), rec.begin(), rec.end());
  return f;
}

}  // namespace

// --- A read error, or a malformed marker, never authorizes deletion ---

TEST(PinStore, UnreadableMarkerLocksButNeverWipes) {
  FakeBackend b;
  b.enroll();
  b.blobs[KEY_WIPE] = {MARKER_VERSION};
  b.readErrors.insert(KEY_WIPE);
  const State s = load(b);
  EXPECT_EQ(s.marker, Marker::Unreadable);
  EXPECT_TRUE(gateRequired(s));
  EXPECT_EQ(gateAction(s), GateAction::StorageError);  // not ResumeWipe
  EXPECT_EQ(resumeWipe(b), WipeResult::Incomplete);
  EXPECT_EQ(b.deletions(), 0);
  EXPECT_TRUE(b.enrolled());
}

TEST(PinStore, MalformedMarkersLockAndAuthorizeNothing) {
  std::vector<std::vector<uint8_t>> bad;
  bad.push_back({2});                                       // single byte, value 2
  bad.push_back({255});                                     // any other byte
  bad.push_back(std::vector<uint8_t>(MARKER_SIZE, 0x09));   // wrong version
  bad.push_back(std::vector<uint8_t>(MARKER_SIZE - 1, 1));  // short
  bad.push_back(std::vector<uint8_t>(MARKER_SIZE + 1, 1));  // long
  for (const auto& marker : bad) {
    FakeBackend b;
    b.enroll();
    b.blobs[KEY_WIPE] = marker;
    b.card->token.assign(TOKEN_SIZE, 1);  // even a token that would match
    EXPECT_EQ(gateAction(load(b)), GateAction::StorageError);
    EXPECT_EQ(resumeWipe(b), WipeResult::Incomplete);
    EXPECT_EQ(b.deletions(), 0);
  }
}

// --- Starting a wipe ---

TEST(PinStore, NothingIsDeletedUntilCardTokenAndMarkerAreDurable) {
  {
    FakeBackend b;  // no randomness
    b.enroll();
    b.randomFails = true;
    EXPECT_EQ(startWipe(b), WipeResult::NotStarted);
    EXPECT_EQ(b.deletions(), 0);
  }
  {
    FakeBackend b;  // card token can't be written
    b.enroll();
    b.tokenWriteFails = true;
    EXPECT_EQ(startWipe(b), WipeResult::NotStarted);
    EXPECT_EQ(b.deletions(), 0);
    EXPECT_EQ(b.blobs.count(KEY_WIPE), 0u);
  }
  {
    FakeBackend b;  // marker can't be written: the card token is taken back
    b.enroll();
    b.writeFails.insert(KEY_WIPE);
    EXPECT_EQ(startWipe(b), WipeResult::NotStarted);
    EXPECT_EQ(b.deletions(), 0);
    EXPECT_TRUE(b.card->token.empty());
    EXPECT_TRUE(b.enrolled());
    EXPECT_EQ(gateAction(load(b)), GateAction::Prompt);
  }
}

TEST(PinStore, CompleteWipeOpensEmpty) {
  FakeBackend b;
  b.enroll();
  EXPECT_EQ(startWipe(b), WipeResult::Done);
  EXPECT_FALSE(b.enrolled());
  EXPECT_TRUE(b.card->dirs.empty());
  EXPECT_FALSE(b.totpStored);
  EXPECT_EQ(b.blobs.count(KEY_WIPE), 0u);
  EXPECT_TRUE(b.card->token.empty());
  EXPECT_EQ(gateAction(load(b)), GateAction::Open);
}

// --- Interrupted wipes stay locked and finish on the same card only ---

TEST(PinStore, UnreadableVaultEntryKeepsTheWipePending) {
  FakeBackend b;
  b.enroll();
  b.card->unreadableEntries.insert("vault");  // root lists fine, /vault doesn't
  EXPECT_EQ(startWipe(b), WipeResult::Incomplete);
  EXPECT_TRUE(b.enrolled());
  EXPECT_EQ(gateAction(load(b)), GateAction::ResumeWipe);
  b.card->unreadableEntries.clear();
  EXPECT_EQ(resumeWipe(b), WipeResult::Done);
  EXPECT_EQ(gateAction(load(b)), GateAction::Open);
}

TEST(PinStore, InterruptedWipeNeverTouchesAnotherCard) {
  FakeBackend b;
  b.enroll();
  Card cardA;
  b.card = &cardA;
  cardA.removeFails.insert("vault");  // interrupted partway on card A
  EXPECT_EQ(startWipe(b), WipeResult::Incomplete);
  ASSERT_FALSE(cardA.token.empty());

  Card cardB;  // the next boot has a different card in it
  b.card = &cardB;
  const int nvsBefore = b.nvsDeletes;
  EXPECT_EQ(gateAction(load(b)), GateAction::ResumeWipe);
  EXPECT_EQ(resumeWipe(b), WipeResult::WrongCard);
  EXPECT_EQ(cardB.deletes, 0);
  EXPECT_EQ(cardB.dirs.size(), 4u);
  EXPECT_EQ(b.nvsDeletes, nvsBefore);
  EXPECT_TRUE(b.enrolled());
  EXPECT_EQ(gateAction(load(b)), GateAction::ResumeWipe);  // still pending, still locked

  b.card = &cardA;  // the original card comes back
  cardA.removeFails.clear();
  EXPECT_EQ(resumeWipe(b), WipeResult::Done);
  EXPECT_TRUE(cardA.dirs.empty());
  EXPECT_EQ(cardB.dirs.size(), 4u);
}

TEST(PinStore, CardWithAnotherWipesTokenIsAlsoTheWrongCard) {
  FakeBackend b;
  b.enroll();
  Card cardA;
  b.card = &cardA;
  cardA.readable = false;
  EXPECT_EQ(startWipe(b), WipeResult::NotStarted);  // can't bind to an unreadable card
  cardA.readable = true;
  cardA.removeFails.insert("recon");
  EXPECT_EQ(startWipe(b), WipeResult::Incomplete);

  Card cardB;
  cardB.token.assign(TOKEN_SIZE, 0x7f);  // left over from some other wipe
  b.card = &cardB;
  EXPECT_EQ(resumeWipe(b), WipeResult::WrongCard);
  EXPECT_EQ(cardB.deletes, 0);
}

// A restart after a failure at any single step must leave the menu locked
// with the wipe queued, never open with data still on the card.
TEST(PinStore, FailureAtEveryCleanupStepStaysLockedAndResumable) {
  enum Step { Totp, CardDirs, Fails, RecordKey, MarkerKey };
  for (int step = Totp; step <= MarkerKey; step++) {
    FakeBackend b;
    b.enroll();
    b.u8s[KEY_FAILS] = 3;
    if (step == Totp) b.eraseTotpFails = true;
    if (step == CardDirs) b.card->removeFails.insert("vault");
    if (step == Fails) b.eraseFails.insert(KEY_FAILS);
    if (step == RecordKey) b.eraseFails.insert(KEY_RECORD);
    if (step == MarkerKey) b.eraseFails.insert(KEY_WIPE);
    EXPECT_EQ(startWipe(b), WipeResult::Incomplete) << "step " << step;

    const State s = load(b);  // "restart"
    EXPECT_TRUE(gateRequired(s)) << "step " << step;
    EXPECT_EQ(gateAction(s), GateAction::ResumeWipe) << "step " << step;
    if (step <= RecordKey) {
      EXPECT_TRUE(b.enrolled()) << "enrollment erased early at step " << step;
    }

    b.eraseTotpFails = false;
    b.card->removeFails.clear();
    b.eraseFails.clear();
    EXPECT_EQ(resumeWipe(b), WipeResult::Done) << "step " << step;
    EXPECT_EQ(gateAction(load(b)), GateAction::Open) << "step " << step;
  }
}

// --- Failed-attempt counter ---

TEST(PinStore, AttemptsSurviveRestart) {
  FakeBackend b;
  b.enroll(FLAG_PIN_ENABLED);
  State s = load(b);
  EXPECT_EQ(onWrongPin(b, s, FLAG_PIN_ENABLED), WrongPin::Retry);
  EXPECT_EQ(onWrongPin(b, s, FLAG_PIN_ENABLED), WrongPin::Retry);
  s = load(b);  // restart
  EXPECT_EQ(s.fails, 2);
  EXPECT_EQ(onWrongPin(b, s, FLAG_PIN_ENABLED), WrongPin::Retry);
  EXPECT_EQ(load(b).fails, 3);
}

TEST(PinStore, UnreadableCounterLocks) {
  FakeBackend b;
  b.enroll();
  b.u8s[KEY_FAILS] = 4;
  b.readErrors.insert(KEY_FAILS);
  const State s = load(b);
  EXPECT_FALSE(s.failsReadable);
  EXPECT_EQ(gateAction(s), GateAction::StorageError);
}

TEST(PinStore, ThresholdAttemptThatCantBeStoredNeverWipes) {
  const uint8_t flags = FLAG_PIN_ENABLED | FLAG_AUTO_WIPE;
  for (const char* fault : {"write", "readback"}) {
    FakeBackend b;
    b.enroll(flags);
    State s = load(b);
    for (int i = 0; i < MAX_FAILS - 1; i++) ASSERT_EQ(onWrongPin(b, s, flags), WrongPin::Retry);
    if (std::string(fault) == "write") {
      b.writeFails.insert(KEY_FAILS);
    } else {
      b.readErrors.insert(KEY_FAILS);
    }
    EXPECT_EQ(onWrongPin(b, s, flags), WrongPin::StorageLocked) << fault;  // the 5th attempt
    EXPECT_EQ(b.deletions(), 0) << fault;
    EXPECT_TRUE(b.enrolled()) << fault;
  }
}

TEST(PinStore, ThresholdAttemptThatIsStoredWipes) {
  const uint8_t flags = FLAG_PIN_ENABLED | FLAG_AUTO_WIPE;
  FakeBackend b;
  b.enroll(flags);
  State s = load(b);
  for (int i = 0; i < MAX_FAILS - 1; i++) ASSERT_EQ(onWrongPin(b, s, flags), WrongPin::Retry);
  EXPECT_EQ(onWrongPin(b, s, flags), WrongPin::Wipe);
}

// --- Migration ---

TEST(PinStore, LegacyImportsThenCardCopyIsRemoved) {
  FakeBackend b;
  b.putLegacy(FLAG_PIN_ENABLED, 0x33);
  EXPECT_EQ(migrate(b), Migration::Imported);
  EXPECT_TRUE(b.enrolled());
  EXPECT_FALSE(b.card->legacyPresent);
  const State s = load(b);
  EXPECT_EQ(gateAction(s), GateAction::Prompt);
  EXPECT_FALSE(s.fromLegacy);
  EXPECT_EQ(s.rec.pinHash[0], 0x33);
}

TEST(PinStore, FailedImportKeepsTheLegacyPinInCharge) {
  FakeBackend b;
  b.putLegacy(FLAG_PIN_ENABLED, 0x33);
  b.writeFails.insert(KEY_RECORD);
  EXPECT_EQ(migrate(b), Migration::Pending);
  EXPECT_TRUE(b.card->legacyPresent);
  const State s = load(b);
  EXPECT_TRUE(s.fromLegacy);
  EXPECT_EQ(gateAction(s), GateAction::Prompt);  // locked, unlockable with the old PIN
}

TEST(PinStore, MalformedLegacyFileLocksTheGate) {
  FakeBackend b;
  b.putLegacy(FLAG_PIN_ENABLED, 0x33);
  b.card->legacy.resize(LEGACY_SIZE - 1);  // truncated
  EXPECT_EQ(migrate(b), Migration::LegacyInvalid);
  EXPECT_EQ(gateAction(load(b)), GateAction::StorageError);
  b.putLegacy(FLAG_PIN_ENABLED, 0);  // PIN on, hash missing
  EXPECT_EQ(migrate(b), Migration::LegacyInvalid);
  EXPECT_EQ(gateAction(load(b)), GateAction::StorageError);
}

TEST(PinStore, UnreadableSecurityEntryLocksTheGate) {
  FakeBackend b;
  b.card->unreadableEntries.insert("security");  // root lists fine, /security doesn't
  EXPECT_EQ(migrate(b), Migration::LegacyInvalid);
  EXPECT_EQ(gateAction(load(b)), GateAction::StorageError);
  b.card->unreadableEntries.clear();
  b.card->readable = false;
  EXPECT_EQ(gateAction(load(b)), GateAction::StorageError);
}

TEST(PinStore, PowerCutAfterImportIsCleanedUpNextBoot) {
  FakeBackend b;
  b.putLegacy(FLAG_PIN_ENABLED, 0x33);
  b.legacyRemoveFails = true;
  EXPECT_EQ(migrate(b), Migration::Pending);
  EXPECT_TRUE(b.enrolled());
  EXPECT_TRUE(b.card->legacyPresent);
  b.legacyRemoveFails = false;
  EXPECT_EQ(migrate(b), Migration::CleanedUp);
  EXPECT_FALSE(b.card->legacyPresent);
}

TEST(PinStore, DifferentCardCopyIsLeftAlone) {
  FakeBackend b;
  b.enroll();
  b.putLegacy(FLAG_PIN_ENABLED, 0x99);
  EXPECT_EQ(migrate(b), Migration::Conflict);
  EXPECT_TRUE(b.card->legacyPresent);
  EXPECT_EQ(load(b).rec.pinHash[0], 0x11);  // internal record wins
}

TEST(PinStore, DisabledLegacyPinImportsNothing) {
  FakeBackend b;
  b.putLegacy(0, 0);
  EXPECT_EQ(migrate(b), Migration::Imported);
  EXPECT_FALSE(b.enrolled());
  EXPECT_EQ(gateAction(load(b)), GateAction::Open);
}

// --- Commit outcome uncertain: the card keeps its token ---

TEST(PinStore, MarkerCommittedButReadbackFailedStillResumesOnTheSameCard) {
  FakeBackend b;
  b.enroll();
  Card cardA;
  b.card = &cardA;
  b.commitThenFailOnce.insert(KEY_WIPE);
  EXPECT_EQ(startWipe(b), WipeResult::NotStarted);
  EXPECT_EQ(b.deletions(), 0);
  EXPECT_FALSE(cardA.token.empty());                       // kept: the marker did land
  EXPECT_EQ(gateAction(load(b)), GateAction::ResumeWipe);  // reboot: pending
  EXPECT_EQ(resumeWipe(b), WipeResult::Done);              // and card A is recognized
  EXPECT_TRUE(cardA.dirs.empty());
}

TEST(PinStore, MarkerThatVerifiablyFailedTakesTheTokenBack) {
  FakeBackend b;
  b.enroll();
  b.writeFails.insert(KEY_WIPE);  // nothing committed
  EXPECT_EQ(startWipe(b), WipeResult::NotStarted);
  EXPECT_TRUE(b.card->token.empty());
}

// --- Same gate session after a wipe that didn't finish ---

TEST(PinStore, UnreadableMarkerAfterTheAttemptLocksThisSession) {
  FakeBackend b;
  b.enroll(FLAG_PIN_ENABLED | FLAG_DURESS_SET);
  b.commitThenFailOnce.insert(KEY_WIPE);  // the marker commit lands...
  b.readErrors.insert(KEY_WIPE);          // ...and every read of it then fails
  EXPECT_EQ(startWipe(b), WipeResult::NotStarted);
  EXPECT_EQ(b.deletions(), 0);
  EXPECT_FALSE(b.card->token.empty());                        // kept: it may have landed
  EXPECT_EQ(afterUnfinishedWipe(b), AfterWipe::Locked);       // no re-prompt this session
  EXPECT_EQ(gateAction(load(b)), GateAction::StorageError);   // and locked on reload
}

TEST(PinStore, LandedMarkerAfterTheAttemptGoesStraightToRecovery) {
  FakeBackend b;
  b.enroll(FLAG_PIN_ENABLED | FLAG_DURESS_SET);
  b.commitThenFailOnce.insert(KEY_WIPE);
  EXPECT_EQ(startWipe(b), WipeResult::NotStarted);
  EXPECT_EQ(afterUnfinishedWipe(b), AfterWipe::Resume);
}

TEST(PinStore, MarkerThatNeverLandedAllowsAnotherPrompt) {
  FakeBackend b;
  b.enroll(FLAG_PIN_ENABLED | FLAG_DURESS_SET);
  b.writeFails.insert(KEY_WIPE);
  EXPECT_EQ(startWipe(b), WipeResult::NotStarted);
  EXPECT_EQ(afterUnfinishedWipe(b), AfterWipe::Prompt);
}

TEST(PinStore, IncompleteWipeWithReadableMarkerResumes) {
  FakeBackend b;
  b.enroll(FLAG_PIN_ENABLED | FLAG_DURESS_SET);
  b.card->removeFails.insert("vault");
  EXPECT_EQ(startWipe(b), WipeResult::Incomplete);
  EXPECT_EQ(afterUnfinishedWipe(b), AfterWipe::Resume);
}

// --- Boot: nothing on a foreign card changes while a wipe is pending ---

TEST(PinStore, BootWithPendingWipeLeavesAnotherCardsCredentialsAlone) {
  FakeBackend b;
  b.enroll(FLAG_PIN_ENABLED | FLAG_DURESS_SET);
  FakeTotp totp(b);
  uint8_t totpBuf[recon::totp::STORE_MAX + 1];

  Card cardA;
  b.card = &cardA;
  cardA.removeFails.insert("vault");  // A's wipe erases TOTP, then stops on the card
  EXPECT_EQ(startWipe(b), WipeResult::Incomplete);
  EXPECT_FALSE(b.totpStored);

  Card cardB;  // reboot with card B, which has its own legacy credentials
  cardB.totpLegacy = legacyTotpFile();
  cardB.totpLegacyPresent = true;
  cardB.legacy.assign(LEGACY_SIZE, 0);
  cardB.legacy[0] = FLAG_PIN_ENABLED;
  memset(cardB.legacy.data() + 1, 0x5a, 32);
  cardB.legacyPresent = true;
  const Card before = cardB;
  b.card = &cardB;

  Migration pinResult = Migration::NoLegacy;
  bool totpRan = false;
  const bool ran = migrateOnBoot(
      b,
      [&] {
        totpRan = true;
        recon::totp::migrate(totp, totpBuf);
      },
      pinResult);
  EXPECT_FALSE(ran);
  EXPECT_FALSE(totpRan);
  EXPECT_FALSE(totp.stored);                       // B's accounts never imported
  EXPECT_EQ(cardB.totpLegacy, before.totpLegacy);  // B's files byte-identical
  EXPECT_TRUE(cardB.totpLegacyPresent);
  EXPECT_EQ(cardB.legacy, before.legacy);
  EXPECT_TRUE(cardB.legacyPresent);
  EXPECT_EQ(cardB.deletes, 0);
  EXPECT_EQ(resumeWipe(b), WipeResult::WrongCard);  // and the gate refuses B

  b.card = &cardA;  // A returns: wipe finishes, then migrations may run again
  cardA.removeFails.clear();
  EXPECT_EQ(resumeWipe(b), WipeResult::Done);
  EXPECT_TRUE(migrateOnBoot(b, [&] { recon::totp::migrate(totp, totpBuf); }, pinResult));
  EXPECT_EQ(cardB.totpLegacy, before.totpLegacy);  // B was never inserted again
}

TEST(PinStore, BootWithUnreadableMarkerSkipsMigration) {
  FakeBackend b;
  b.blobs[KEY_WIPE] = {MARKER_VERSION};
  b.readErrors.insert(KEY_WIPE);
  b.putLegacy(FLAG_PIN_ENABLED, 0x33);
  Migration pinResult = Migration::NoLegacy;
  EXPECT_FALSE(migrateOnBoot(b, [] {}, pinResult));
  EXPECT_TRUE(b.card->legacyPresent);
  EXPECT_FALSE(b.enrolled());
}

TEST(PinStore, BootWithoutWipeMigrates) {
  FakeBackend b;
  b.putLegacy(FLAG_PIN_ENABLED, 0x33);
  Migration pinResult = Migration::NoLegacy;
  bool othersRan = false;
  EXPECT_TRUE(migrateOnBoot(b, [&] { othersRan = true; }, pinResult));
  EXPECT_TRUE(othersRan);
  EXPECT_EQ(pinResult, Migration::Imported);
}
