#pragma once

// Pure selection math for AppCategoryActivity: stepping a selection over a flat
// entry list while skipping section-header rows. No display or input deps, so
// it is unit-tested natively. isHeader(i) reports whether row i is a header.
// M2 categories hold no headers yet; they appear once the recon/offense/tools
// categories populate (M3-5), matching Biscuit's grouped submenus.
namespace apps::nav {

constexpr int wrapNext(int i, int count) { return (i + 1) % count; }
constexpr int wrapPrev(int i, int count) { return (i + count - 1) % count; }

// First selectable row at or after `from` (wrapping); -1 if every row is a header.
template <typename IsHeader>
int firstSelectable(int count, int from, IsHeader isHeader) {
  if (count <= 0) return -1;
  int idx = ((from % count) + count) % count;
  for (int step = 0; step < count; ++step, idx = wrapNext(idx, count)) {
    if (!isHeader(idx)) return idx;
  }
  return -1;
}

// Next selectable row after `current` (wrapping); `current` if it is the only
// one, -1 if none are.
template <typename IsHeader>
int nextSelectable(int count, int current, IsHeader isHeader) {
  if (count <= 0) return -1;
  int idx = current;
  for (int step = 0; step < count; ++step) {
    idx = wrapNext(idx, count);
    if (!isHeader(idx)) return idx;
  }
  return -1;
}

// Previous selectable row before `current`, mirror of nextSelectable.
template <typename IsHeader>
int prevSelectable(int count, int current, IsHeader isHeader) {
  if (count <= 0) return -1;
  int idx = current;
  for (int step = 0; step < count; ++step) {
    idx = wrapPrev(idx, count);
    if (!isHeader(idx)) return idx;
  }
  return -1;
}

}  // namespace apps::nav
