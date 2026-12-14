#include "QrGeneratorActivity.h"

#include <EpdFontFamily.h>
#include <GfxRenderer.h>
#include <HalStorage.h>
#include <I18n.h>

#include <algorithm>
#include <memory>
#include <string>

#include "MappedInputManager.h"
#include "activities/RenderLock.h"
#include "activities/util/KeyboardEntryActivity.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "util/ButtonNavigator.h"
#include "util/QrUtils.h"

// ---- saved links ----

void QrGeneratorActivity::loadLinks() {
  savedLinks.clear();
  HalFile f = Storage.open(LINKS_PATH);
  if (!f) return;

  std::string content;
  char buf[256];
  int n;
  while ((n = f.read(reinterpret_cast<uint8_t*>(buf), sizeof(buf))) > 0) content.append(buf, static_cast<size_t>(n));
  f.close();

  size_t start = 0;
  while (start < content.size() && static_cast<int>(savedLinks.size()) < MAX_LINKS) {
    const size_t nl = content.find('\n', start);
    const std::string line = (nl == std::string::npos) ? content.substr(start) : content.substr(start, nl - start);
    if (!line.empty()) savedLinks.push_back(line);
    if (nl == std::string::npos) break;
    start = nl + 1;
  }
}

void QrGeneratorActivity::saveLinks() {
  Storage.mkdir(LINKS_DIR);
  HalFile f = Storage.open(LINKS_PATH, O_WRITE | O_CREAT | O_TRUNC);
  if (!f) return;
  for (const auto& l : savedLinks) {
    f.write(reinterpret_cast<const uint8_t*>(l.data()), l.size());
    f.write(reinterpret_cast<const uint8_t*>("\n"), 1);
  }
  f.flush();
  f.close();
}

void QrGeneratorActivity::addCurrentLink() {
  if (textPayload.empty()) return;
  if (std::find(savedLinks.begin(), savedLinks.end(), textPayload) != savedLinks.end()) {
    showMessage("Already saved");
    return;
  }
  if (static_cast<int>(savedLinks.size()) >= MAX_LINKS) {
    showMessage("List full (16)");
    return;
  }
  savedLinks.push_back(textPayload);
  saveLinks();
  showMessage("Saved");
}

// ---- helpers ----

void QrGeneratorActivity::showMessage(const char* m, unsigned long ms) {
  snprintf(msgBuf, sizeof(msgBuf), "%s", m);
  msgUntilMs = millis() + ms;
  requestUpdate();
}

void QrGeneratorActivity::handleListInput(int& index, int count) {
  const bool swap = mappedInput.isNavDirectionSwapped();
  const auto next = swap ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
  const auto prev = swap ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
  const auto nextAlt = swap ? MappedInputManager::Button::Left : MappedInputManager::Button::Right;
  const auto prevAlt = swap ? MappedInputManager::Button::Right : MappedInputManager::Button::Left;
  if (mappedInput.wasReleased(next) || mappedInput.wasReleased(nextAlt)) {
    index = ButtonNavigator::nextIndex(index, count);
    requestUpdate();
  }
  if (mappedInput.wasReleased(prev) || mappedInput.wasReleased(prevAlt)) {
    index = ButtonNavigator::previousIndex(index, count);
    requestUpdate();
  }
}

void QrGeneratorActivity::promptText() {
  startActivityForResult(
      std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, "QR text / URL", "", 512, InputType::Url),
      [this](const ActivityResult& result) {
        if (result.isCancelled) {
          requestUpdate();  // back to list
          return;
        }
        textPayload = std::get<KeyboardResult>(result.data).text;
        if (textPayload.empty()) {
          requestUpdate();
          return;
        }
        state = QR_DISPLAY;
        requestUpdate();
      });
}

// ---- lifecycle ----

void QrGeneratorActivity::onEnter() {
  Activity::onEnter();
  loadLinks();
  state = LIST;
  selectedIndex = 0;
  textPayload.clear();
  msgUntilMs = 0;
  requestUpdate();
}

void QrGeneratorActivity::onExit() { Activity::onExit(); }

void QrGeneratorActivity::loop() {
  using B = MappedInputManager::Button;

  if (msgUntilMs && millis() >= msgUntilMs) {
    msgUntilMs = 0;
    msgBuf[0] = '\0';
    requestUpdate();
  }

  if (state == LIST) {
    const int count = static_cast<int>(savedLinks.size()) + 1;
    handleListInput(selectedIndex, count);
    if (mappedInput.wasReleased(B::Back)) {
      finish();
      return;
    }
    if (mappedInput.wasReleased(B::Confirm)) {
      if (selectedIndex < static_cast<int>(savedLinks.size())) {
        textPayload = savedLinks[selectedIndex];
        state = QR_DISPLAY;
        requestUpdate();
      } else {
        promptText();  // "+ New text"
      }
    }
    return;
  }

  // QR_DISPLAY
  if (mappedInput.wasReleased(B::Back)) {
    state = LIST;
    requestUpdate();
    return;
  }
  if (mappedInput.wasReleased(B::Confirm)) {
    addCurrentLink();  // save current payload
  }
}

// ---- render ----

void QrGeneratorActivity::render(RenderLock&&) {
  renderer.clearScreen();
  if (state == LIST) {
    renderList();
    renderer.displayBuffer();
  } else {
    renderQr();
    renderer.displayBuffer(HalDisplay::FULL_REFRESH);
  }
}

void QrGeneratorActivity::renderList() const {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const Rect headerRect{0, metrics.topPadding, pageWidth, metrics.headerHeight};
  const int leftPad = metrics.contentSidePadding;
  GUI.drawHeader(renderer, headerRect, tr(STR_QR_GENERATOR), "Pick or create");

  int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 6;
  const int lineH = renderer.getLineHeight(UI_10_FONT_ID) + 8;
  const int maxW = pageWidth - 2 * leftPad - 20;
  const int count = static_cast<int>(savedLinks.size()) + 1;

  for (int i = 0; i < count; i++) {
    const bool sel = i == selectedIndex;
    std::string label;
    if (i < static_cast<int>(savedLinks.size()))
      label = renderer.truncatedText(UI_10_FONT_ID, savedLinks[i].c_str(), maxW);
    else
      label = "+ New text / URL";
    const std::string line = (sel ? std::string("> ") : std::string("  ")) + label;
    renderer.drawText(UI_10_FONT_ID, leftPad, y, line.c_str(), true,
                      sel ? EpdFontFamily::BOLD : EpdFontFamily::REGULAR);
    y += lineH;
  }

  if (msgUntilMs && millis() < msgUntilMs) GUI.drawPopup(renderer, msgBuf);

  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}

void QrGeneratorActivity::renderQr() const {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const bool showMsg = msgUntilMs && millis() < msgUntilMs;
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_QR_GENERATOR),
                 showMsg ? msgBuf : "");

  const int availableWidth = pageWidth - 40;
  const int availableHeight =
      pageHeight - metrics.topPadding - metrics.headerHeight - metrics.verticalSpacing * 2 - metrics.buttonHintsHeight;
  const int startY = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const Rect qrBounds{20, startY, availableWidth, availableHeight};
  QrUtils::drawQrCode(renderer, qrBounds, textPayload);

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Save", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}
