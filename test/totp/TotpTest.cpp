#include <gtest/gtest.h>

#include <cstdint>
#include <cstring>

#include "activities/apps/recon/Totp.h"

namespace {
using recon::totp::base32Decode;
using recon::totp::truncate;
}  // namespace

TEST(Totp, Base32Rfc4648Vectors) {
  uint8_t out[16];
  int n = base32Decode("JBSWY3DP", out, sizeof(out));  // "Hello"
  EXPECT_EQ(n, 5);
  EXPECT_EQ(memcmp(out, "Hello", 5), 0);

  // Lowercase accepted, spaces/padding ignored
  n = base32Decode("jbswy3dp", out, sizeof(out));
  EXPECT_EQ(n, 5);
  EXPECT_EQ(memcmp(out, "Hello", 5), 0);
  n = base32Decode("JBSW Y3DP======", out, sizeof(out));
  EXPECT_EQ(n, 5);
  EXPECT_EQ(memcmp(out, "Hello", 5), 0);
}

TEST(Totp, Rfc4226TruncationVectors) {
  // RFC 4226 Appendix D, counter 0: HMAC -> 755224 (6 digits), 84755224 (8)
  const uint8_t h0[20] = {0xcc, 0x93, 0xcf, 0x18, 0x50, 0x8d, 0x94, 0x93, 0x4c, 0x64,
                          0xb6, 0x5d, 0x8b, 0xa7, 0x66, 0x7f, 0xb7, 0xcd, 0xe4, 0xb0};
  EXPECT_EQ(truncate(h0, 6), 755224u);
  EXPECT_EQ(truncate(h0, 8), 84755224u);

  // counter 1: HMAC -> 287082
  const uint8_t h1[20] = {0x75, 0xa4, 0x8a, 0x19, 0xd4, 0xcb, 0xe1, 0x00, 0x64, 0x4e,
                          0x8a, 0xc1, 0x39, 0x7e, 0xea, 0x74, 0x7a, 0x2d, 0x33, 0xab};
  EXPECT_EQ(truncate(h1, 6), 287082u);
}

namespace {
struct Rec {
  char name[recon::totp::NAME_CAP];
  char secret[recon::totp::SECRET_CAP];
};
}  // namespace

TEST(Totp, StoredAccountValidation) {
  using recon::totp::validAccount;
  Rec r{};
  strcpy(r.name, "GitHub");
  strcpy(r.secret, "JBSWY3DPEHPK3PXP");
  EXPECT_TRUE(validAccount(r.name, r.secret, 6, 30));
  EXPECT_TRUE(validAccount(r.name, r.secret, 8, 60));
  EXPECT_FALSE(validAccount(r.name, r.secret, 5, 30));  // digits out of range
  EXPECT_FALSE(validAccount(r.name, r.secret, 9, 30));
  EXPECT_FALSE(validAccount(r.name, r.secret, 6, 0));  // period zero
  EXPECT_FALSE(validAccount(r.name, r.secret, 6, 121));

  Rec empty{};
  strcpy(empty.secret, "JBSWY3DP");
  EXPECT_FALSE(validAccount(empty.name, empty.secret, 6, 30));  // empty name

  Rec unterminated{};
  memset(unterminated.name, 'A', sizeof(unterminated.name));  // no terminator inside the field
  strcpy(unterminated.secret, "JBSWY3DP");
  EXPECT_FALSE(validAccount(unterminated.name, unterminated.secret, 6, 30));

  Rec badSecret{};
  strcpy(badSecret.name, "x");
  strcpy(badSecret.secret, "JBSW!3DP");  // not Base32
  EXPECT_FALSE(validAccount(badSecret.name, badSecret.secret, 6, 30));
  strcpy(badSecret.secret, "====");  // decodes to nothing
  EXPECT_FALSE(validAccount(badSecret.name, badSecret.secret, 6, 30));
  memset(badSecret.secret, 'A', sizeof(badSecret.secret));  // no terminator
  EXPECT_FALSE(validAccount(badSecret.name, badSecret.secret, 6, 30));
}
