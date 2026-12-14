#pragma once
#include <functional>
#include <utility>
#include <vector>

#include "activities/Activity.h"
#include "components/themes/BaseTheme.h"  // UIIcon, Rect, GUI
#include "util/ButtonNavigator.h"

// Generic category submenu for the Apps dashboard. Rows are section headers,
// launchable apps, or not-yet-ported "(soon)" placeholders.
class AppCategoryActivity final : public Activity {
 public:
  struct AppEntry {
    const char* name = "";
    const char* description = nullptr;
    UIIcon icon = File;
    bool isSectionHeader = false;
    bool enabled = false;  // false = "(soon)" placeholder, inert on Confirm
    // std::function, not a function pointer: M3+ launchers capture renderer/
    // mappedInput to push constructed activities, not just call goTo* globals.
    std::function<void()> launch = nullptr;
  };

  static AppEntry SectionHeader(const char* label) {
    AppEntry e;
    e.name = label;
    e.isSectionHeader = true;
    return e;
  }

  static AppEntry App(const char* name, const char* description, UIIcon icon, std::function<void()> launch) {
    return AppEntry{name, description, icon, false, true, std::move(launch)};
  }

  static AppEntry Soon(const char* name, const char* description, UIIcon icon) {
    return AppEntry{name, description, icon, false, false, nullptr};
  }

  AppCategoryActivity(GfxRenderer& renderer, MappedInputManager& mappedInput, const char* title,
                      std::vector<AppEntry> entries)
      : Activity("AppCategory", renderer, mappedInput), title(title), entries(std::move(entries)) {}

  void onEnter() override;
  void loop() override;
  void render(RenderLock&&) override;

 private:
  const char* title;
  std::vector<AppEntry> entries;
  ButtonNavigator buttonNavigator;
  int selectorIndex = 0;
  bool backPressedHere = false;  // ignore a stale Back release from a child

  int entryCount() const { return static_cast<int>(entries.size()); }
  bool isHeader(int i) const { return entries[i].isSectionHeader; }
};
