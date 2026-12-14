#pragma once

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>

#include "DeviceStore.h"

// SD card rules for the legacy migration and the duress wipe. "Missing" here
// means the parent folder was listed end to end without an error and the
// entry wasn't in it. Any open, listing or close error is Io::Error, so an
// unreadable entry is never mistaken for a deleted one. All I/O goes through
// CardOps so the rules can be tested with injected faults.
namespace recon::cardfiles {

class CardOps {
 public:
  virtual ~CardOps() = default;
  // Lists folder `dir` looking for `name` (case-insensitive, as FAT is).
  // Ok if found, Missing only after a clean, complete listing, else Error.
  virtual Io find(const char* dir, const char* name) = 0;
  // Reads up to len bytes. False on any open, read or close error.
  virtual bool readAll(const char* path, uint8_t* buf, size_t& len) = 0;
  // Creates or truncates, writes, closes. False unless every step succeeds.
  virtual bool write(const char* path, const uint8_t* buf, size_t len) = 0;
  virtual bool remove(const char* path) = 0;
  virtual bool removeDir(const char* path) = 0;  // recursive
  virtual bool rmdir(const char* path) = 0;      // empty folders only
};

// The real card (DeviceStore.cpp).
CardOps& card();

inline void topLevelPath(const char* name, char* out, size_t cap) { snprintf(out, cap, "/%s", name); }
inline void filePath(const char* dirName, const char* fileName, char* out, size_t cap) {
  snprintf(out, cap, "/%s/%s", dirName, fileName);
}

// Where a file inside a top-level folder stands: both levels must list cleanly.
inline Io lookup(CardOps& c, const char* dirName, const char* fileName) {
  const Io d = c.find("/", dirName);
  if (d != Io::Ok) return d;
  char dir[48];
  topLevelPath(dirName, dir, sizeof(dir));
  return c.find(dir, fileName);
}

// Reads /dirName/fileName. Missing only when verifiably absent.
inline Io readFile(CardOps& c, const char* dirName, const char* fileName, uint8_t* buf, size_t& len) {
  const Io state = lookup(c, dirName, fileName);
  if (state != Io::Ok) return state;
  char path[64];
  filePath(dirName, fileName, path, sizeof(path));
  return c.readAll(path, buf, len) ? Io::Ok : Io::Error;
}

// Deletes one file, then its folder only if nothing else is in it. True when
// the file is verifiably gone. A failed delete is a failure even if the entry
// later looks absent.
inline bool removeFileAndEmptyParent(CardOps& c, const char* dirName, const char* fileName) {
  const Io state = lookup(c, dirName, fileName);
  if (state == Io::Error) return false;
  if (state == Io::Ok) {
    char path[64];
    filePath(dirName, fileName, path, sizeof(path));
    if (!c.remove(path) || lookup(c, dirName, fileName) != Io::Missing) return false;
  }
  if (c.find("/", dirName) == Io::Ok) {
    char dir[48];
    topLevelPath(dirName, dir, sizeof(dir));
    c.rmdir(dir);  // fails, as intended, when other files are inside
  }
  return true;
}

// Deletes a whole top-level folder. True when it is verifiably gone.
inline bool removeTree(CardOps& c, const char* dirName) {
  const Io state = c.find("/", dirName);
  if (state == Io::Missing) return true;
  if (state == Io::Error) return false;
  char dir[48];
  topLevelPath(dirName, dir, sizeof(dir));
  return c.removeDir(dir) && c.find("/", dirName) == Io::Missing;
}

// Root-level files (the wipe's card token).
inline Io readRootFile(CardOps& c, const char* name, uint8_t* buf, size_t& len) {
  const Io state = c.find("/", name);
  if (state != Io::Ok) return state;
  char path[48];
  topLevelPath(name, path, sizeof(path));
  return c.readAll(path, buf, len) ? Io::Ok : Io::Error;
}

// Writes, then reads back and compares. True only on an exact match.
inline bool writeRootFileVerified(CardOps& c, const char* name, const uint8_t* buf, size_t len) {
  char path[48];
  topLevelPath(name, path, sizeof(path));
  if (!c.write(path, buf, len)) return false;
  uint8_t back[32];
  if (len > sizeof(back)) return false;
  size_t got = sizeof(back);
  const bool same = c.readAll(path, back, got) && got == len && memcmp(back, buf, len) == 0;
  memset(back, 0, sizeof(back));
  return same;
}

inline bool removeRootFile(CardOps& c, const char* name) {
  const Io state = c.find("/", name);
  if (state == Io::Missing) return true;
  if (state == Io::Error) return false;
  char path[48];
  topLevelPath(name, path, sizeof(path));
  return c.remove(path) && c.find("/", name) == Io::Missing;
}

}  // namespace recon::cardfiles
