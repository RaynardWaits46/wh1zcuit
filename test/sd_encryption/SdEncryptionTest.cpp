#include <gtest/gtest.h>

#include <string>

#include "activities/apps/recon/SdEncryption.h"

namespace {
using recon::sdcrypt::isBencName;
using recon::sdcrypt::isEligibleExt;
}  // namespace

TEST(SdEncryption, EligibleExtensionsMatch) {
  EXPECT_TRUE(isEligibleExt("notes.txt"));
  EXPECT_TRUE(isEligibleExt("config.cfg"));
  EXPECT_TRUE(isEligibleExt("capture.csv"));
  EXPECT_TRUE(isEligibleExt("blob.dat"));
  EXPECT_TRUE(isEligibleExt("data.json"));
  EXPECT_TRUE(isEligibleExt("archive.tar.csv"));  // last extension wins
}

TEST(SdEncryption, IneligibleExtensionsRejected) {
  EXPECT_FALSE(isEligibleExt("image.png"));
  EXPECT_FALSE(isEligibleExt("book.epub"));
  EXPECT_FALSE(isEligibleExt("noextension"));
  EXPECT_FALSE(isEligibleExt(".txtfile"));  // no dot before end segment
  EXPECT_FALSE(isEligibleExt("data.json.gz"));
  EXPECT_FALSE(isEligibleExt(nullptr));
}

TEST(SdEncryption, BencDetection) {
  EXPECT_TRUE(isBencName("notes.txt.benc"));
  EXPECT_TRUE(isBencName("a.benc"));
  EXPECT_FALSE(isBencName(".benc"));  // nothing before the suffix
  EXPECT_FALSE(isBencName("notes.txt"));
  EXPECT_FALSE(isBencName("benc"));
  EXPECT_FALSE(isBencName(nullptr));
}

namespace {
struct Store {
  bool occupied = false;
  bool canRename = true;
  bool canRemove = true;
  bool source = true;
  bool temp = true;

  bool exists(const char*) const { return occupied; }
  bool rename(const char*, const char*) {
    if (!canRename) return false;
    occupied = true;
    temp = false;
    return true;
  }
  bool remove(const char* path) {
    if (strcmp(path, "temp") == 0) {
      temp = false;
      return true;
    }
    if (canRemove) source = false;
    return canRemove;
  }
};
}  // namespace

TEST(SdEncryption, FailedPublicationPreservesSource) {
  for (int failure = 0; failure < 4; ++failure) {
    Store store;
    store.occupied = failure == 1;
    store.canRename = failure != 2;
    store.canRemove = failure != 3;
    EXPECT_FALSE(recon::sdcrypt::publishFile(store, "source", "temp", "dest", failure != 0));
    EXPECT_TRUE(store.source);
    EXPECT_FALSE(store.temp);
    EXPECT_EQ(store.occupied, failure == 1 || failure == 3);
  }
}

TEST(SdEncryption, SuccessfulPublicationRemovesSource) {
  Store store;
  EXPECT_TRUE(recon::sdcrypt::publishFile(store, "source", "temp", "dest", true));
  EXPECT_FALSE(store.source);
  EXPECT_TRUE(store.occupied);
}

TEST(SdEncryption, RecognizesFatExtensionCase) {
  EXPECT_TRUE(isEligibleExt("notes.TxT"));
  EXPECT_TRUE(isBencName("notes.txt.BENC"));
}

TEST(SdEncryption, InterruptedWritesAndDestinationNames) {
  EXPECT_TRUE(recon::sdcrypt::hasTemporarySuffix("file.txt.TMP"));
  EXPECT_TRUE(recon::sdcrypt::hasTemporarySuffix(".encrypt_verify.tmp"));
  EXPECT_FALSE(recon::sdcrypt::hasTemporarySuffix("file.tmp.txt"));
  EXPECT_TRUE(recon::sdcrypt::eligibleName(std::string_view("notes.txt.benc", 9)));
  EXPECT_FALSE(recon::sdcrypt::eligibleName(std::string_view("notes.bin.benc", 9)));
}

TEST(SdEncryption, PassphraseLengthRules) {
  EXPECT_FALSE(recon::sdcrypt::acceptablePassphrase(""));
  EXPECT_FALSE(recon::sdcrypt::acceptablePassphrase("1234"));
  EXPECT_FALSE(recon::sdcrypt::acceptablePassphrase("123456789"));
  EXPECT_TRUE(recon::sdcrypt::acceptablePassphrase("1234567890"));
  EXPECT_TRUE(recon::sdcrypt::acceptablePassphrase(std::string(64, 'x')));
  EXPECT_FALSE(recon::sdcrypt::acceptablePassphrase(std::string(65, 'x')));
}
