#include <gtest/gtest.h>

#include <map>
#include <set>
#include <string>
#include <vector>

#include "activities/apps/recon/CardFiles.h"

using namespace recon::cardfiles;
using recon::Io;

namespace {

// A tiny case-sensitive filesystem with per-folder listing faults.
class FakeCard : public CardOps {
 public:
  std::set<std::string> dirs{"/"};
  std::map<std::string, std::vector<uint8_t>> files;
  std::set<std::string> listingFails;  // listing this folder errors out
  std::set<std::string> removeFails;   // remove() returns false (entry may still vanish)
  bool removeLiesButDeletes = false;   // remove() deletes, then reports failure
  bool corruptWrites = false;          // write() "succeeds" but stores other bytes

  static std::string parentOf(const std::string& p) {
    const auto slash = p.rfind('/');
    return slash == 0 ? "/" : p.substr(0, slash);
  }
  static std::string join(const std::string& dir, const std::string& name) {
    return dir == "/" ? "/" + name : dir + "/" + name;
  }

  Io find(const char* dir, const char* name) override {
    if (listingFails.count(dir) || !dirs.count(dir)) return Io::Error;
    const std::string p = join(dir, name);
    return dirs.count(p) || files.count(p) ? Io::Ok : Io::Missing;
  }
  bool readAll(const char* path, uint8_t* buf, size_t& len) override {
    auto it = files.find(path);
    if (it == files.end()) return false;
    const size_t n = std::min(len, it->second.size());
    memcpy(buf, it->second.data(), n);
    len = n;
    return true;
  }
  bool write(const char* path, const uint8_t* buf, size_t len) override {
    if (!dirs.count(parentOf(path))) return false;
    files[path].assign(buf, buf + len);
    if (corruptWrites && len) files[path][0] ^= 0xFF;
    return true;
  }
  bool remove(const char* path) override {
    if (removeFails.count(path)) return false;
    const bool existed = files.erase(path) > 0;
    return existed && !removeLiesButDeletes;
  }
  bool removeDir(const char* path) override {
    if (removeFails.count(path)) return false;
    const std::string prefix = std::string(path) + "/";
    for (auto it = files.begin(); it != files.end();) it = it->first.rfind(prefix, 0) == 0 ? files.erase(it) : ++it;
    for (auto it = dirs.begin(); it != dirs.end();) it = it->rfind(prefix, 0) == 0 ? dirs.erase(it) : ++it;
    dirs.erase(path);
    return true;
  }
  bool rmdir(const char* path) override {
    const std::string prefix = std::string(path) + "/";
    for (const auto& f : files) {
      if (f.first.rfind(prefix, 0) == 0) return false;
    }
    return dirs.erase(path) > 0;
  }

  void mkfile(const std::string& path, std::vector<uint8_t> data = {1, 2, 3}) {
    dirs.insert(parentOf(path));
    files[path] = std::move(data);
  }
};

}  // namespace

TEST(CardFiles, UnreadableFolderIsAnErrorNotMissing) {
  FakeCard c;
  c.mkfile("/security/pin.dat");
  c.listingFails.insert("/security");  // root lists, the folder doesn't
  uint8_t buf[8];
  size_t len = sizeof(buf);
  EXPECT_EQ(readFile(c, "security", "pin.dat", buf, len), Io::Error);
  EXPECT_FALSE(removeFileAndEmptyParent(c, "security", "pin.dat"));
  EXPECT_TRUE(c.files.count("/security/pin.dat"));
}

TEST(CardFiles, MissingOnlyAfterACleanListing) {
  FakeCard c;
  uint8_t buf[8];
  size_t len = sizeof(buf);
  EXPECT_EQ(readFile(c, "security", "pin.dat", buf, len), Io::Missing);
  c.listingFails.insert("/");
  EXPECT_EQ(readFile(c, "security", "pin.dat", buf, len), Io::Error);
}

TEST(CardFiles, LegacyCleanupKeepsUnrelatedFiles) {
  FakeCard c;
  c.mkfile("/totp/totp.dat");
  c.mkfile("/totp/keep.txt");
  EXPECT_TRUE(removeFileAndEmptyParent(c, "totp", "totp.dat"));
  EXPECT_FALSE(c.files.count("/totp/totp.dat"));
  EXPECT_TRUE(c.files.count("/totp/keep.txt"));
  EXPECT_TRUE(c.dirs.count("/totp"));

  FakeCard alone;
  alone.mkfile("/totp/totp.dat");
  EXPECT_TRUE(removeFileAndEmptyParent(alone, "totp", "totp.dat"));
  EXPECT_FALSE(alone.dirs.count("/totp"));  // empty folder goes too
}

TEST(CardFiles, FailedDeleteIsHonoredEvenIfTheEntryVanished) {
  FakeCard c;
  c.mkfile("/security/pin.dat");
  c.removeLiesButDeletes = true;
  EXPECT_FALSE(removeFileAndEmptyParent(c, "security", "pin.dat"));
  c.mkfile("/vault/a.txt");
  c.removeFails.insert("/vault");
  EXPECT_FALSE(removeTree(c, "vault"));
  EXPECT_TRUE(c.dirs.count("/vault"));
}

TEST(CardFiles, RemoveTreeNeedsAVerifiedAbsence) {
  FakeCard c;
  c.mkfile("/vault/a.txt");
  c.listingFails.insert("/");
  EXPECT_FALSE(removeTree(c, "vault"));  // can't even tell whether it's there
  c.listingFails.clear();
  EXPECT_TRUE(removeTree(c, "vault"));
  EXPECT_FALSE(c.dirs.count("/vault"));
  EXPECT_TRUE(removeTree(c, "vault"));  // already gone, verifiably
}

TEST(CardFiles, TokenWriteIsReadBackAndCompared) {
  FakeCard c;
  const uint8_t token[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
  EXPECT_TRUE(writeRootFileVerified(c, ".wh1zw1t-wipe", token, sizeof(token)));
  uint8_t back[17];
  size_t len = sizeof(back);
  EXPECT_EQ(readRootFile(c, ".wh1zw1t-wipe", back, len), Io::Ok);
  EXPECT_EQ(len, sizeof(token));
  c.corruptWrites = true;
  EXPECT_FALSE(writeRootFileVerified(c, ".wh1zw1t-wipe", token, sizeof(token)));
  EXPECT_TRUE(removeRootFile(c, ".wh1zw1t-wipe"));
  len = sizeof(back);
  EXPECT_EQ(readRootFile(c, ".wh1zw1t-wipe", back, len), Io::Missing);
}
