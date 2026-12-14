#pragma once
#include <EpdFontFamily.h>

#include <functional>
#include <string>

#include "GfxRenderer.h"
#include "components/UITheme.h"
#include "fontIds.h"

// Shared immediate-mode scrolling list for the recon tiles: two-line rows
// (bold title + small subtitle), the selected row inverted, and a viewport that
// keeps the selection on screen. `listTop` is the caller's retained scroll
// position; this updates it. Row text comes from the title/subtitle callbacks.
namespace recon {

inline void drawScrollList(GfxRenderer& renderer, int contentTop, int contentHeight, int count, int& listTop,
                           int selectorIndex, const std::function<std::string(int)>& title,
                           const std::function<std::string(int)>& subtitle) {
  const int pageWidth = renderer.getScreenWidth();
  const int sidePad = UITheme::getInstance().getMetrics().contentSidePadding;
  const int titleH = renderer.getLineHeight(UI_10_FONT_ID);
  const int subH = renderer.getLineHeight(SMALL_FONT_ID);
  const int rowH = titleH + subH + 14;
  const int visibleRows = contentHeight / rowH;
  if (visibleRows <= 0) return;

  if (selectorIndex < listTop) listTop = selectorIndex;
  if (selectorIndex >= listTop + visibleRows) listTop = selectorIndex - visibleRows + 1;

  for (int row = 0; row < visibleRows && listTop + row < count; row++) {
    const int index = listTop + row;
    const int y = contentTop + row * rowH;
    const bool selected = index == selectorIndex;
    if (selected) renderer.fillRect(0, y, pageWidth, rowH, true);
    const bool ink = !selected;
    renderer.drawText(UI_10_FONT_ID, sidePad, y + 6, title(index).c_str(), ink, EpdFontFamily::BOLD);
    renderer.drawText(SMALL_FONT_ID, sidePad, y + 8 + titleH, subtitle(index).c_str(), ink);
  }
}

}  // namespace recon
