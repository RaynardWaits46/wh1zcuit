#include <gtest/gtest.h>

#include <cstring>
#include <set>

#include "network/ApPassword.h"

using appassword::fromRandom;
using appassword::LENGTH;

TEST(ApPassword, MapsBytesToTwelveUnambiguousSymbols) {
  uint8_t rnd[LENGTH];
  for (size_t i = 0; i < LENGTH; i++) rnd[i] = static_cast<uint8_t>(i);
  char out[LENGTH + 1];
  ASSERT_TRUE(fromRandom(rnd, sizeof(rnd), out));
  EXPECT_EQ(strlen(out), LENGTH);
  EXPECT_STREQ(out, "23456789abcd");
  for (const char* c = out; *c; c++) EXPECT_EQ(strchr("01ilo", *c), nullptr);
}

TEST(ApPassword, SkipsBiasedBytes) {
  // 248..255 would bias the first symbols; they are skipped, not folded in.
  uint8_t rnd[LENGTH + 8];
  for (size_t i = 0; i < 8; i++) rnd[i] = static_cast<uint8_t>(248 + i);
  for (size_t i = 0; i < LENGTH; i++) rnd[8 + i] = 30;  // last symbol
  char out[LENGTH + 1];
  ASSERT_TRUE(fromRandom(rnd, sizeof(rnd), out));
  EXPECT_STREQ(out, "zzzzzzzzzzzz");
}

TEST(ApPassword, FailsWhenRandomnessRunsOut) {
  uint8_t rnd[LENGTH] = {};
  rnd[3] = 255;  // one byte rejected leaves only 11 usable
  char out[LENGTH + 1];
  EXPECT_FALSE(fromRandom(rnd, sizeof(rnd), out));
}

TEST(ApPassword, EverySymbolIsReachable) {
  std::set<char> seen;
  char out[LENGTH + 1];
  for (unsigned start = 0; start < appassword::LIMIT; start += LENGTH) {
    uint8_t rnd[LENGTH];
    for (size_t i = 0; i < LENGTH; i++) rnd[i] = static_cast<uint8_t>((start + i) % appassword::LIMIT);
    ASSERT_TRUE(fromRandom(rnd, sizeof(rnd), out));
    seen.insert(out, out + LENGTH);
  }
  EXPECT_EQ(seen.size(), appassword::ALPHABET_SIZE);
}
