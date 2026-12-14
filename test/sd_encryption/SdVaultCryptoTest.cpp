#include <gtest/gtest.h>

#include <vector>

#include "activities/apps/recon/SdVaultCrypto.h"

using namespace recon::sdcrypt;

TEST(SdVaultCrypto, RoundTripsEveryBlockBoundaryAndMaximumFile) {
  VaultKey key;
  uint8_t iv[16]{};
  for (const size_t size : {0u, 1u, 15u, 16u, 17u, 31u, 32u, 32767u, 32768u}) {
    std::vector<uint8_t> plain(paddedSize(size), 1);
    std::vector<uint8_t> record(headerSize + plain.size() + tagSize);
    ASSERT_TRUE(seal(key, iv, plain.data(), size, "file.txt", record.data()));
    std::fill(plain.begin(), plain.end(), 0);
    size_t length = ~size_t{};
    ASSERT_TRUE(unseal(key, record.data(), record.size(), "file.txt", plain.data(), length));
    ASSERT_EQ(length, size);
    EXPECT_TRUE(std::all_of(plain.begin(), plain.begin() + length, [](uint8_t b) { return b == 1; }));
  }
}

TEST(SdVaultCrypto, RejectsModifiedRecordAndOlderMagicBeforeWritingPlaintext) {
  VaultKey key;
  uint8_t iv[16]{};
  uint8_t plain[16]{};
  uint8_t record[headerSize + sizeof(plain) + tagSize];
  ASSERT_TRUE(seal(key, iv, plain, 5, "a.txt", record));
  memset(plain, 0xaa, sizeof(plain));
  size_t length = 0;
  for (auto& byte : record) {
    byte ^= 1;
    EXPECT_FALSE(unseal(key, record, sizeof(record), "a.txt", plain, length));
    byte ^= 1;
  }
  EXPECT_FALSE(unseal(key, record, sizeof(record) - 1, "a.txt", plain, length));
  key.bytes[32] ^= 1;
  EXPECT_FALSE(unseal(key, record, sizeof(record), "a.txt", plain, length));
  key.bytes[32] ^= 1;
  for (const char* old : {"BENC", "BV02"}) {
    memcpy(record, old, 4);
    EXPECT_FALSE(unseal(key, record, sizeof(record), "a.txt", plain, length));
  }
  EXPECT_TRUE(std::all_of(std::begin(plain), std::end(plain), [](uint8_t b) { return b == 0xaa; }));
}

TEST(SdVaultCrypto, RecordOpensOnlyUnderItsOwnName) {
  VaultKey key;
  uint8_t iv[16]{};
  uint8_t plain[16] = "secret";
  uint8_t record[headerSize + sizeof(plain) + tagSize];
  ASSERT_TRUE(seal(key, iv, plain, 6, "keys.txt", record));
  size_t length = 0;
  EXPECT_FALSE(unseal(key, record, sizeof(record), "notes.txt", plain, length));  // swapped onto another file
  EXPECT_FALSE(unseal(key, record, sizeof(record), "keys.txt.bak", plain, length));
  EXPECT_FALSE(unseal(key, record, sizeof(record), nullptr, plain, length));
  EXPECT_TRUE(unseal(key, record, sizeof(record), "KEYS.TXT", plain, length));  // FAT case change only
  EXPECT_EQ(length, 6u);
  EXPECT_FALSE(seal(key, iv, plain, 6, nullptr, record));
  EXPECT_FALSE(seal(key, iv, plain, 6, "", record));
  const std::string tooLong(maxBoundName + 1, 'a');
  EXPECT_FALSE(seal(key, iv, plain, 6, tooLong.c_str(), record));
}

TEST(SdVaultCrypto, SaltAndPassphraseBothAffectKeys) {
  VaultKey a, b;
  ASSERT_TRUE(derive("test passphrase", a));
  b.salt[0] = 1;
  ASSERT_TRUE(derive("test passphrase", b));
  EXPECT_NE(memcmp(a.bytes, b.bytes, sizeof(a.bytes)), 0);
  b.salt[0] = 0;
  ASSERT_TRUE(derive("other passphrase", b));
  EXPECT_NE(memcmp(a.bytes, b.bytes, sizeof(a.bytes)), 0);
}

TEST(SdVaultCrypto, EncryptionAndAuthenticationKeysDiffer) {
  VaultKey key;
  ASSERT_TRUE(derive("test passphrase", key));
  EXPECT_NE(memcmp(key.bytes, key.bytes + 32, 32), 0);
}

// Expected bytes computed independently: PBKDF2-HMAC-SHA256 (100,000 iterations,
// 32 bytes), HMAC-SHA256 expansion with the BV03 labels, AES-256-CBC with
// PKCS#7, and HMAC-SHA256 over the record, lowercased name, and u16 name length.
TEST(SdVaultCrypto, MatchesIndependentFormatVector) {
  VaultKey key;
  uint8_t iv[16];
  for (size_t i = 0; i < sizeof(iv); ++i) {
    key.salt[i] = static_cast<uint8_t>(i);
    iv[i] = static_cast<uint8_t>(i + 16);
  }
  uint8_t plain[16] = "portable vault";
  uint8_t record[headerSize + sizeof(plain) + tagSize];
  ASSERT_TRUE(derive("test passphrase", key));
  ASSERT_TRUE(seal(key, iv, plain, 14, "Notes.TXT", record));
  constexpr uint8_t expectedCiphertext[16] = {0x9f, 0xc4, 0x02, 0x8c, 0x09, 0x0f, 0xf9, 0x40,
                                              0x44, 0xab, 0xd0, 0xd9, 0x2b, 0xf7, 0x03, 0x1f};
  constexpr uint8_t expectedTag[tagSize] = {
      0x6a, 0x3d, 0x3b, 0x1d, 0xd4, 0x9d, 0xdd, 0x5c, 0x20, 0x72, 0x31, 0x50, 0x23, 0xb4, 0xbc, 0xfc,
      0x3f, 0x9d, 0xa6, 0xc5, 0x06, 0x9f, 0x3c, 0xcd, 0x18, 0x62, 0xbc, 0xe5, 0x2e, 0x8a, 0x82, 0x97,
  };
  EXPECT_EQ(memcmp(record, "BV03", 4), 0);
  EXPECT_EQ(memcmp(record + headerSize, expectedCiphertext, sizeof(expectedCiphertext)), 0);
  EXPECT_EQ(memcmp(record + sizeof(record) - tagSize, expectedTag, tagSize), 0);
}
