#pragma once

#include <mbedtls/aes.h>
extern "C" {
#include <mbedtls/constant_time.h>
}
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <mbedtls/platform_util.h>

#include <algorithm>
#include <cstdint>
#include <cstring>

#include "SdEncryption.h"

namespace recon::sdcrypt {

struct VaultKey {
  uint8_t salt[16]{};
  uint8_t bytes[64]{};  // AES-256 key | HMAC-SHA256 key
  ~VaultKey() { mbedtls_platform_zeroize(bytes, sizeof(bytes)); }
};

constexpr int kdfIterations = 100000;

inline bool hmacSha256(const uint8_t* key, size_t keySize, const uint8_t* data, size_t size, uint8_t out[32]) {
  return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), key, keySize, data, size, out) == 0;
}

// One 32-byte PBKDF2 block, then HMAC expansion into the two keys. Deriving
// 64 bytes straight from PBKDF2 would cost the device two full passes while a
// guesser checking only the authentication key needs one.
inline bool derive(const char* passphrase, VaultKey& key) {
  static constexpr char encLabel[] = "BV03 encryption key";
  static constexpr char macLabel[] = "BV03 authentication key";
  uint8_t master[32];
  bool ok =
      mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256, reinterpret_cast<const uint8_t*>(passphrase), strlen(passphrase),
                                    key.salt, sizeof(key.salt), kdfIterations, sizeof(master), master) == 0;
  ok =
      ok &&
      hmacSha256(master, sizeof(master), reinterpret_cast<const uint8_t*>(encLabel), sizeof(encLabel) - 1, key.bytes) &&
      hmacSha256(master, sizeof(master), reinterpret_cast<const uint8_t*>(macLabel), sizeof(macLabel) - 1,
                 key.bytes + 32);
  mbedtls_platform_zeroize(master, sizeof(master));
  return ok;
}

constexpr size_t maxBoundName = 255;

// HMAC-SHA256 over data, then (when name is set) the ASCII-lowercased name and
// its 16-bit little-endian length. FAT names are case-insensitive, so a case
// change alone must not break the binding.
inline bool mac(const VaultKey& key, const uint8_t* data, size_t size, const char* name, uint8_t out[32]) {
  uint8_t bound[maxBoundName];
  size_t nameSize = 0;
  if (name) {
    nameSize = strlen(name);
    if (nameSize == 0 || nameSize > maxBoundName) return false;
    for (size_t i = 0; i < nameSize; ++i) {
      const auto c = static_cast<uint8_t>(name[i]);
      bound[i] = c >= 'A' && c <= 'Z' ? static_cast<uint8_t>(c + 32) : c;
    }
  }
  const uint8_t nameLength[2] = {static_cast<uint8_t>(nameSize & 0xff), static_cast<uint8_t>(nameSize >> 8)};
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  bool ok = mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1) == 0 &&
            mbedtls_md_hmac_starts(&ctx, key.bytes + 32, 32) == 0 && mbedtls_md_hmac_update(&ctx, data, size) == 0;
  if (ok && name) {
    ok = mbedtls_md_hmac_update(&ctx, bound, nameSize) == 0 &&
         mbedtls_md_hmac_update(&ctx, nameLength, sizeof(nameLength)) == 0;
  }
  ok = ok && mbedtls_md_hmac_finish(&ctx, out) == 0;
  mbedtls_md_free(&ctx);
  return ok;
}

// BV03 | salt | IV | PKCS#7-padded AES-256-CBC ciphertext |
// HMAC-SHA256 over all preceding bytes plus the plaintext file name.
constexpr char magic[4] = {'B', 'V', '0', '3'};
constexpr size_t headerSize = 36;
constexpr size_t tagSize = 32;
constexpr size_t maxPlain = 32 * 1024;

inline bool crypt(const VaultKey& key, bool encrypt, const uint8_t* iv, size_t size, const uint8_t* in, uint8_t* out) {
  uint8_t chain[16];
  memcpy(chain, iv, sizeof(chain));
  mbedtls_aes_context aes;
  mbedtls_aes_init(&aes);
  int rc = encrypt ? mbedtls_aes_setkey_enc(&aes, key.bytes, 256) : mbedtls_aes_setkey_dec(&aes, key.bytes, 256);
  if (rc == 0)
    rc = mbedtls_aes_crypt_cbc(&aes, encrypt ? MBEDTLS_AES_ENCRYPT : MBEDTLS_AES_DECRYPT, size, chain, in, out);
  mbedtls_aes_free(&aes);
  return rc == 0;
}

// The caller reserves paddedSize(length) bytes in plain and header + padded + tag in record.
// name is the plaintext file name (no directory); the record only opens under that name.
inline bool seal(const VaultKey& key, const uint8_t iv[16], uint8_t* plain, size_t length, const char* name,
                 uint8_t* record) {
  if (length > maxPlain || !name) return false;
  const size_t padded = paddedSize(length);
  memset(plain + length, static_cast<int>(padded - length), padded - length);
  memcpy(record, magic, sizeof(magic));
  memcpy(record + 4, key.salt, 16);
  memcpy(record + 20, iv, 16);
  return crypt(key, true, iv, padded, plain, record + headerSize) &&
         mac(key, record, headerSize + padded, name, record + headerSize + padded);
}

inline bool unseal(const VaultKey& key, const uint8_t* record, size_t size, const char* name, uint8_t* plain,
                   size_t& length) {
  if (!name || size < headerSize + 16 + tagSize || size > headerSize + paddedSize(maxPlain) + tagSize ||
      memcmp(record, magic, sizeof(magic)) != 0 || memcmp(record + 4, key.salt, 16) != 0)
    return false;
  const size_t padded = size - headerSize - tagSize;
  uint8_t tag[tagSize];
  if (padded % 16 || !mac(key, record, size - tagSize, name, tag) ||
      mbedtls_ct_memcmp(tag, record + size - tagSize, tagSize) != 0 ||
      !crypt(key, false, record + 20, padded, record + headerSize, plain))
    return false;
  const uint8_t pad = plain[padded - 1];
  if (!pad || pad > 16 || padded - pad > maxPlain ||
      !std::all_of(plain + padded - pad, plain + padded, [pad](uint8_t byte) { return byte == pad; }))
    return false;
  length = padded - pad;
  return true;
}

}  // namespace recon::sdcrypt
