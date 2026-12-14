#include <gtest/gtest.h>

#include <vector>

#include "activities/apps/AppCategoryNav.h"

namespace {
using apps::nav::firstSelectable;
using apps::nav::nextSelectable;
using apps::nav::prevSelectable;

// isHeader predicate from a header mask (true = section header row).
auto mask(std::vector<bool> headers) {
  return [headers](int i) { return headers[i]; };
}
int count(const std::vector<bool>& h) { return static_cast<int>(h.size()); }
}  // namespace

TEST(AppCategoryNav, FirstSelectableSkipsLeadingHeaders) {
  std::vector<bool> h = {true, true, false, false};
  EXPECT_EQ(firstSelectable(count(h), 0, mask(h)), 2);
}

TEST(AppCategoryNav, FirstSelectableReturnsFromRowWhenSelectable) {
  std::vector<bool> h = {false, false, false};
  EXPECT_EQ(firstSelectable(count(h), 1, mask(h)), 1);
}

TEST(AppCategoryNav, FirstSelectableWrapsPastTrailingHeaders) {
  std::vector<bool> h = {false, true, true};
  EXPECT_EQ(firstSelectable(count(h), 1, mask(h)), 0);
}

TEST(AppCategoryNav, NextSkipsHeaders) {
  std::vector<bool> h = {false, true, true, false};
  EXPECT_EQ(nextSelectable(count(h), 0, mask(h)), 3);
}

TEST(AppCategoryNav, NextWrapsToStart) {
  std::vector<bool> h = {false, false};
  EXPECT_EQ(nextSelectable(count(h), 1, mask(h)), 0);
}

TEST(AppCategoryNav, PrevSkipsHeaders) {
  std::vector<bool> h = {false, true, true, false};
  EXPECT_EQ(prevSelectable(count(h), 3, mask(h)), 0);
}

TEST(AppCategoryNav, PrevWrapsToEnd) {
  std::vector<bool> h = {false, false};
  EXPECT_EQ(prevSelectable(count(h), 0, mask(h)), 1);
}

TEST(AppCategoryNav, SingleSelectableStaysPut) {
  std::vector<bool> h = {true, false, true};
  EXPECT_EQ(nextSelectable(count(h), 1, mask(h)), 1);
  EXPECT_EQ(prevSelectable(count(h), 1, mask(h)), 1);
}

TEST(AppCategoryNav, AllHeadersHaveNoSelection) {
  std::vector<bool> h = {true, true};
  EXPECT_EQ(firstSelectable(count(h), 0, mask(h)), -1);
  EXPECT_EQ(nextSelectable(count(h), 0, mask(h)), -1);
  EXPECT_EQ(prevSelectable(count(h), 0, mask(h)), -1);
}

TEST(AppCategoryNav, EmptyListHasNoSelection) {
  EXPECT_EQ(firstSelectable(0, 0, mask({})), -1);
  EXPECT_EQ(nextSelectable(0, 0, mask({})), -1);
  EXPECT_EQ(prevSelectable(0, 0, mask({})), -1);
}
