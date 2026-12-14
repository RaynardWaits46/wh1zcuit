#include <gtest/gtest.h>

#include <string>

#include "activities/apps/recon/Cipher.h"

namespace {
using namespace recon::cipher;
const std::string kMsg = "Hello, World!";
}  // namespace

TEST(Cipher, Rot13KnownAndInvolution) {
  EXPECT_EQ(rot13("Hello"), "Uryyb");
  EXPECT_EQ(rot13(rot13(kMsg)), kMsg);  // ROT13 is its own inverse
}

TEST(Cipher, CaesarShiftAndInverse) {
  EXPECT_EQ(caesar("abc", 3), "def");
  EXPECT_EQ(caesar("XYZ", 3), "ABC");  // wraps
  EXPECT_EQ(caesar(caesar(kMsg, 5), -5), kMsg);
  EXPECT_EQ(caesar(caesar(kMsg, 7), 19), kMsg);  // 7 + 19 = 26 -> identity
}

TEST(Cipher, AtbashInvolution) {
  EXPECT_EQ(atbash("abc"), "zyx");
  EXPECT_EQ(atbash("ABC"), "ZYX");
  EXPECT_EQ(atbash(atbash(kMsg)), kMsg);
}

TEST(Cipher, VigenereRoundTripViaInverseKey) {
  const std::string key = "KEY";
  const std::string enc = vigenere("ATTACKATDAWN", key);
  EXPECT_EQ(enc, "KXRKGIKXBKAL");  // known Vigenere vector
  // decode = re-encode with the complementary key (26 - k)
  std::string inv;
  for (char c : key) inv += static_cast<char>('A' + (26 - (c - 'A')) % 26);
  EXPECT_EQ(vigenere(enc, inv), "ATTACKATDAWN");
}

TEST(Cipher, XorIsSelfInverse) {
  const std::string key = "secret";
  EXPECT_EQ(xorCipher(xorCipher(kMsg, key), key), kMsg);
}

TEST(Cipher, Base64KnownAndRoundTrip) {
  EXPECT_EQ(base64Encode("Man"), "TWFu");
  EXPECT_EQ(base64Encode("Ma"), "TWE=");
  EXPECT_EQ(base64Encode("M"), "TQ==");
  EXPECT_EQ(base64Decode("TWFu"), "Man");
  EXPECT_EQ(base64Decode(base64Encode(kMsg)), kMsg);
}
