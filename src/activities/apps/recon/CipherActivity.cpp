#include "CipherActivity.h"

#include <EpdFontFamily.h>
#include <GfxRenderer.h>
#include <I18n.h>

#include <cstdlib>
#include <memory>
#include <string>

#include "Cipher.h"
#include "MappedInputManager.h"
#include "activities/RenderLock.h"
#include "activities/util/KeyboardEntryActivity.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "util/ButtonNavigator.h"

const char* const CipherActivity::CIPHER_NAMES[CipherActivity::CIPHER_COUNT] = {
    "ROT13", "Caesar", "Vigenere", "XOR", "Atbash", "Base64 Encode", "Base64 Decode"};

bool CipherActivity::needsKey() const {
  return cipherIndex == 1 || cipherIndex == 2 || cipherIndex == 3;  // Caesar, Vigenere, XOR
}

void CipherActivity::computeResult() {
  using namespace recon::cipher;
  switch (cipherIndex) {
    case 0:
      result = rot13(inputText);
      break;
    case 1:
      result = caesar(inputText, atoi(keyText.c_str()));
      break;
    case 2:
      result = vigenere(inputText, keyText);
      break;
    case 3:
      result = xorCipher(inputText, keyText);
      break;
    case 4:
      result = atbash(inputText);
      break;
    case 5:
      result = base64Encode(inputText);
      break;
    case 6:
      result = base64Decode(inputText);
      break;
    default:
      result = inputText;
      break;
  }
}

void CipherActivity::onEnter() {
  Activity::onEnter();
  state = SELECT_CIPHER;
  cipherIndex = 0;
  inputText.clear();
  keyText.clear();
  result.clear();
  requestUpdate();
}

void CipherActivity::onExit() { Activity::onExit(); }

void CipherActivity::handleListInput(int& index, int count) {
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

void CipherActivity::startInputFlow() {
  startActivityForResult(std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, "Input text", "", 200),
                         [this](const ActivityResult& r) {
                           if (r.isCancelled) return;
                           inputText = std::get<KeyboardResult>(r.data).text;
                           if (needsKey()) {
                             const char* prompt = (cipherIndex == 1) ? "Shift (e.g. 3)" : "Key";
                             startActivityForResult(
                                 std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, prompt, "", 64),
                                 [this](const ActivityResult& r2) {
                                   if (r2.isCancelled) return;
                                   keyText = std::get<KeyboardResult>(r2.data).text;
                                   computeResult();
                                   state = RESULT;
                                   requestUpdate();
                                 });
                           } else {
                             keyText.clear();
                             computeResult();
                             state = RESULT;
                             requestUpdate();
                           }
                         });
}

void CipherActivity::loop() {
  using B = MappedInputManager::Button;

  if (state == SELECT_CIPHER) {
    handleListInput(cipherIndex, CIPHER_COUNT);
    if (mappedInput.wasReleased(B::Back)) {
      finish();
      return;
    }
    if (mappedInput.wasReleased(B::Confirm)) {
      startInputFlow();
    }
    return;
  }

  // RESULT
  if (mappedInput.wasReleased(B::Back)) {
    state = SELECT_CIPHER;
    requestUpdate();
  }
}

void CipherActivity::render(RenderLock&&) {
  renderer.clearScreen();
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Cipher Tools");

  if (state == SELECT_CIPHER) {
    renderSelect();
  } else {
    renderResult();
  }
  renderer.displayBuffer();
}

void CipherActivity::renderSelect() const {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int leftPad = metrics.contentSidePadding;
  int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 6;
  const int lineH = renderer.getLineHeight(UI_10_FONT_ID) + 8;

  for (int i = 0; i < CIPHER_COUNT; i++) {
    const bool sel = i == cipherIndex;
    const std::string line = (sel ? std::string("> ") : std::string("  ")) + CIPHER_NAMES[i];
    renderer.drawText(UI_10_FONT_ID, leftPad, y, line.c_str(), true,
                      sel ? EpdFontFamily::BOLD : EpdFontFamily::REGULAR);
    y += lineH;
  }

  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}

void CipherActivity::renderResult() const {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int leftPad = metrics.contentSidePadding;
  int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 6;
  const int lineH = renderer.getLineHeight(UI_10_FONT_ID) + 2;
  const int smallH = renderer.getLineHeight(SMALL_FONT_ID) + 2;
  constexpr int PER_LINE = 46;

  renderer.drawText(SMALL_FONT_ID, leftPad, y, CIPHER_NAMES[cipherIndex]);
  y += smallH + 4;

  renderer.drawText(SMALL_FONT_ID, leftPad, y, "Input:");
  y += smallH;
  for (size_t i = 0, line = 0; i < inputText.size() && line < 4; i += PER_LINE, line++) {
    renderer.drawText(UI_10_FONT_ID, leftPad, y, inputText.substr(i, PER_LINE).c_str());
    y += lineH;
  }
  y += 6;

  renderer.drawText(SMALL_FONT_ID, leftPad, y, "Result:");
  y += smallH;
  for (size_t i = 0, line = 0; i < result.size() && line < 6; i += PER_LINE, line++) {
    renderer.drawText(UI_10_FONT_ID, leftPad, y, result.substr(i, PER_LINE).c_str());
    y += lineH;
  }

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}
