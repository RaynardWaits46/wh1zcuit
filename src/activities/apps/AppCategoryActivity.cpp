#include "AppCategoryActivity.h"

#include <I18n.h>

#include <algorithm>
#include <cstdio>
#include <string>

#include "AppCategoryNav.h"
#include "MappedInputManager.h"
#include "components/UITheme.h"
#include "fontIds.h"

// Match the shared long-press-to-home hold used by the reader and file browser
// (ReaderUtils.h / FileBrowserActivity.cpp both define it as 1000).
namespace {
constexpr unsigned long GO_HOME_MS = 1000;
}

void AppCategoryActivity::onEnter() {
  Activity::onEnter();
  backPressedHere = false;
  const int first = apps::nav::firstSelectable(entryCount(), 0, [this](int i) { return isHeader(i); });
  selectorIndex = first < 0 ? 0 : first;
  requestUpdate();
}

void AppCategoryActivity::loop() {
  const auto header = [this](int i) { return isHeader(i); };

  buttonNavigator.onNext([this, &header] {
    const int n = apps::nav::nextSelectable(entryCount(), selectorIndex, header);
    if (n >= 0 && n != selectorIndex) {
      selectorIndex = n;
      requestUpdate();
    }
  });
  buttonNavigator.onPrevious([this, &header] {
    const int p = apps::nav::prevSelectable(entryCount(), selectorIndex, header);
    if (p >= 0 && p != selectorIndex) {
      selectorIndex = p;
      requestUpdate();
    }
  });

  // Confirm launches an enabled entry; placeholders are inert.
  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    const auto& e = entries[selectorIndex];
    if (!isHeader(selectorIndex) && e.enabled && e.launch) {
      e.launch();
      return;
    }
  }

  // Only act on a Back release that began on this screen (not one left by a child).
  if (mappedInput.wasPressed(MappedInputManager::Button::Back)) {
    backPressedHere = true;
  }
  const unsigned long heldTime = mappedInput.getHeldTime();
  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
    if (!backPressedHere) return;
    backPressedHere = false;
    if (heldTime >= GO_HOME_MS) {
      onGoHome();
    } else {
      finish();
    }
  }
}

void AppCategoryActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();

  renderer.clearScreen();

  const int appCount = static_cast<int>(
      std::count_if(entries.begin(), entries.end(), [](const AppEntry& e) { return !e.isSectionHeader; }));
  char subtitle[24];
  snprintf(subtitle, sizeof(subtitle), "%d %s", appCount, appCount == 1 ? "app" : "apps");

  const int headerY = metrics.topPadding;
  GUI.drawHeader(renderer, Rect{0, headerY, pageWidth, metrics.headerHeight}, title, subtitle);

  const int listTop = headerY + metrics.headerHeight + metrics.verticalSpacing;
  const int listHeight = pageHeight - listTop - metrics.buttonHintsHeight - metrics.verticalSpacing;

  GUI.drawButtonMenu(
      renderer, Rect{0, listTop, pageWidth, listHeight}, entryCount(), selectorIndex,
      [this](int index) -> std::string {
        const AppEntry& e = entries[index];
        if (e.isSectionHeader) {
          return std::string("\xE2\x94\x80\xE2\x94\x80 ") + e.name + " \xE2\x94\x80\xE2\x94\x80";
        }
        if (!e.enabled) return std::string(e.name) + "  (soon)";
        return std::string(e.name);
      },
      [this](int index) -> UIIcon { return entries[index].icon; });

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), tr(STR_SELECT), "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);

  renderer.displayBuffer();
}
