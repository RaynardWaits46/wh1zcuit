#include "DeviceStore.h"

#include <HalStorage.h>
#include <Logging.h>
#include <mbedtls/platform_util.h>
#include <nvs.h>
#include <strings.h>

#include <cstring>
#include <memory>
#include <new>

#include "CardFiles.h"

namespace recon {

namespace devicestore {

namespace {

class Handle {
 public:
  // h is declared before err so it is initialized first; nvs_open then fills it.
  Handle(const char* ns, nvs_open_mode_t mode) : h(0), err(nvs_open(ns, mode, &h)) {}
  ~Handle() {
    if (err == ESP_OK) nvs_close(h);
  }
  Handle(const Handle&) = delete;
  Handle& operator=(const Handle&) = delete;
  nvs_handle_t h;
  esp_err_t err;
};

Io classify(esp_err_t err) {
  if (err == ESP_OK) return Io::Ok;
  if (err == ESP_ERR_NVS_NOT_FOUND) return Io::Missing;
  return Io::Error;
}

bool readBackMatches(const char* ns, const char* key, const uint8_t* expect, size_t len) {
  Handle nvs(ns, NVS_READONLY);
  if (nvs.err != ESP_OK) return false;
  size_t size = 0;
  if (nvs_get_blob(nvs.h, key, nullptr, &size) != ESP_OK || size != len) return false;
  // Stack for small records (the 66-byte PIN record). The TOTP store (up to
  // about 1.6 KB) gets a short-lived heap copy, freed before returning; too
  // big for the activity stack, and only allocated on an explicit save.
  uint8_t small[128];
  std::unique_ptr<uint8_t[]> big;
  uint8_t* back = small;
  if (len > sizeof(small)) {
    big.reset(new (std::nothrow) uint8_t[len]);
    if (!big) return false;
    back = big.get();
  }
  bool same = nvs_get_blob(nvs.h, key, back, &size) == ESP_OK && size == len && memcmp(back, expect, len) == 0;
  mbedtls_platform_zeroize(back, len);
  return same;
}

}  // namespace

Io getBlob(const char* ns, const char* key, uint8_t* buf, size_t& len) {
  Handle nvs(ns, NVS_READONLY);
  if (nvs.err != ESP_OK) return classify(nvs.err);
  size_t size = 0;
  esp_err_t err = nvs_get_blob(nvs.h, key, nullptr, &size);
  if (err != ESP_OK) return classify(err);
  if (size > len) return Io::Error;
  err = nvs_get_blob(nvs.h, key, buf, &size);
  if (err != ESP_OK) return Io::Error;
  len = size;
  return Io::Ok;
}

bool setBlob(const char* ns, const char* key, const uint8_t* buf, size_t len) {
  {
    Handle nvs(ns, NVS_READWRITE);
    if (nvs.err != ESP_OK) return false;
    if (nvs_set_blob(nvs.h, key, buf, len) != ESP_OK || nvs_commit(nvs.h) != ESP_OK) return false;
  }
  return readBackMatches(ns, key, buf, len);
}

Io getU8(const char* ns, const char* key, uint8_t& value) {
  Handle nvs(ns, NVS_READONLY);
  if (nvs.err != ESP_OK) return classify(nvs.err);
  return classify(nvs_get_u8(nvs.h, key, &value));
}

bool setU8(const char* ns, const char* key, uint8_t value) {
  Handle nvs(ns, NVS_READWRITE);
  return nvs.err == ESP_OK && nvs_set_u8(nvs.h, key, value) == ESP_OK && nvs_commit(nvs.h) == ESP_OK;
}

bool erase(const char* ns, const char* key) {
  {
    Handle nvs(ns, NVS_READWRITE);
    if (nvs.err == ESP_ERR_NVS_NOT_FOUND) return true;  // namespace never created
    if (nvs.err != ESP_OK) {
      LOG_DBG("NVS", "erase %s/%s: open failed: %s", ns, key, esp_err_to_name(nvs.err));
      return false;
    }
    const esp_err_t err = nvs_erase_key(nvs.h, key);
    const esp_err_t commit = nvs_commit(nvs.h);
    LOG_DBG("NVS", "erase %s/%s: erase=%s commit=%s", ns, key, esp_err_to_name(err), esp_err_to_name(commit));
    if (err != ESP_OK && err != ESP_ERR_NVS_NOT_FOUND) return false;
    if (commit != ESP_OK) return false;
  }
  // Verify: the key must now read as missing, not as an error.
  Handle nvs(ns, NVS_READONLY);
  if (nvs.err == ESP_ERR_NVS_NOT_FOUND) return true;
  if (nvs.err != ESP_OK) {
    LOG_DBG("NVS", "erase %s/%s: verify open failed: %s", ns, key, esp_err_to_name(nvs.err));
    return false;
  }
  const esp_err_t found = nvs_find_key(nvs.h, key, nullptr);
  LOG_DBG("NVS", "erase %s/%s: verify %s", ns, key, esp_err_to_name(found));
  return found == ESP_ERR_NVS_NOT_FOUND;
}

Io present(const char* ns, const char* key) {
  Handle nvs(ns, NVS_READONLY);
  if (nvs.err != ESP_OK) return classify(nvs.err);
  return classify(nvs_find_key(nvs.h, key, nullptr));
}

bool matches(const char* ns, const char* key, const uint8_t* buf, size_t len) {
  return readBackMatches(ns, key, buf, len);
}

}  // namespace devicestore

namespace cardfiles {

namespace {

class StorageCardOps final : public CardOps {
 public:
  Io find(const char* dir, const char* name) override {
    HalFile d = Storage.open(dir);
    if (!d) return Io::Error;
    if (!d.isDirectory()) {
      d.close();
      return Io::Error;
    }
    Io result = Io::Missing;
    HalFile entry;
    while ((entry = d.openNextFile())) {
      char entryName[256] = {};
      const size_t n = entry.getName(entryName, sizeof(entryName));
      entry.close();
      if (n == 0 || n >= sizeof(entryName) - 1) {
        result = Io::Error;  // an entry we can't name could be the one we want
        break;
      }
      if (strcasecmp(entryName, name) == 0) {
        result = Io::Ok;
        break;
      }
    }
    const bool listingFailed = d.getError() != 0;
    const bool closed = d.close();
    if (result == Io::Missing && (listingFailed || !closed)) return Io::Error;
    return result;
  }

  bool readAll(const char* path, uint8_t* buf, size_t& len) override {
    HalFile f = Storage.open(path);
    if (!f) return false;
    if (f.isDirectory()) {
      f.close();
      return false;
    }
    const int got = len ? f.read(buf, len) : 0;
    const bool closed = f.close();
    if (got < 0 || !closed) return false;
    len = static_cast<size_t>(got);
    return true;
  }

  bool write(const char* path, const uint8_t* buf, size_t len) override {
    HalFile f = Storage.open(path, O_WRITE | O_CREAT | O_TRUNC);
    if (!f) return false;
    const bool written = f.write(buf, len) == len;
    f.flush();
    const bool clean = f.getError() == 0;
    return f.close() && written && clean;
  }

  bool remove(const char* path) override { return Storage.remove(path); }
  bool removeDir(const char* path) override { return Storage.removeDir(path); }
  bool rmdir(const char* path) override { return Storage.rmdir(path); }
};

}  // namespace

CardOps& card() {
  static StorageCardOps ops;
  return ops;
}

}  // namespace cardfiles

}  // namespace recon
