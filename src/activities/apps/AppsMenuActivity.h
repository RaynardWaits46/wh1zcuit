#pragma once
#include "activities/Activity.h"

// Biscuit tile dashboard on the CrossPoint Activity framework: an 8-tile 2x4
// grid of app categories. Confirm opens a category; Back returns home.
class AppsMenuActivity final : public Activity {
 public:
  AppsMenuActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("AppsMenu", renderer, mappedInput) {}

  void onEnter() override;
  void loop() override;
  void render(RenderLock&&) override;

  static constexpr int ITEM_COUNT = 8;
  static constexpr int COLS = 2;
  static constexpr int ROWS = 4;

 private:
  int selectorIndex = 0;

  int getRow() const { return selectorIndex / COLS; }
  int getCol() const { return selectorIndex % COLS; }

  void openCategory(int index);
  void drawTile(int index, int x, int y, int w, int h, bool selected) const;
};
