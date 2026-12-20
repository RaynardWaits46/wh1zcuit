#include "BleSpamActivity.h"

#include <BlePageTurner.h>
#include <EpdFontFamily.h>
#include <I18n.h>
#include <NimBLEAdvertising.h>
#include <NimBLEDevice.h>
#include <esp_random.h>
#include <host/ble_gap.h>

#include <cstdio>
#include <string>

#include "../recon/ReconListView.h"
#include "MappedInputManager.h"
#include "activities/RenderLock.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "util/ButtonNavigator.h"

bool BleSpamActivity::radioReleased() const {
  const bleturner::Status status = bleturner::status();
  if (!status.compiledIn) return true;
  return !status.running && !status.starting && !status.stopping && !status.connecting;
}

const char* BleSpamActivity::typeName(ble_spam::Type type) {
  switch (type) {
    case ble_spam::Type::AppleActions:
      return tr(STR_BLE_SPAM_APPLE_ACTIONS);
    case ble_spam::Type::Android:
      return tr(STR_BLE_SPAM_ANDROID);
    case ble_spam::Type::Windows:
      return tr(STR_BLE_SPAM_WINDOWS);
    case ble_spam::Type::Samsung:
      return tr(STR_BLE_SPAM_SAMSUNG);
    case ble_spam::Type::All:
      return tr(STR_BLE_SPAM_ALL);
  }
  return "";
}

const char* BleSpamActivity::typeDescription(ble_spam::Type type) {
  switch (type) {
    case ble_spam::Type::AppleActions:
      return tr(STR_BLE_SPAM_APPLE_ACTIONS_DESC);
    case ble_spam::Type::Android:
      return tr(STR_BLE_SPAM_ANDROID_DESC);
    case ble_spam::Type::Windows:
      return tr(STR_BLE_SPAM_WINDOWS_DESC);
    case ble_spam::Type::Samsung:
      return tr(STR_BLE_SPAM_SAMSUNG_DESC);
    case ble_spam::Type::All:
      return tr(STR_BLE_SPAM_ALL_DESC);
  }
  return "";
}

void BleSpamActivity::onEnter() {
  Activity::onEnter();
  state = DISCLAIMER;
  selectedType = ble_spam::Type::All;
  menuIndex = static_cast<int>(selectedType);
  listTop = 0;
  bleInitialized = false;
  randomAddressActive = false;
  rotationIndex = 0;
  updatedCount = 0;
  failedCount = 0;
  requestUpdate();
}

void BleSpamActivity::onExit() {
  Activity::onExit();
  releaseRadio();
}

void BleSpamActivity::releaseRadio() {
  if (bleInitialized) {
    NimBLEDevice::getAdvertising()->stop();
    if (randomAddressActive) NimBLEDevice::setOwnAddrType(BLE_OWN_ADDR_PUBLIC);
    NimBLEDevice::deinit(true);
    bleInitialized = false;
    randomAddressActive = false;
  }
}

void BleSpamActivity::startBroadcasting() {
  {
    RenderLock lock;
    selectedType = static_cast<ble_spam::Type>(menuIndex);
    rotationIndex = 0;
    updatedCount = 0;
    failedCount = 0;
    state = STARTING;
  }
  requestUpdate();
}

void BleSpamActivity::stopBroadcasting() {
  releaseRadio();
  {
    RenderLock lock;
    state = MENU;
  }
  requestUpdate();
}

bool BleSpamActivity::rotateAddress() {
  const auto address = ble_spam::makeStaticAddress(esp_random(), esp_random());
  if (!NimBLEDevice::setOwnAddr(address.data()) || !NimBLEDevice::setOwnAddrType(BLE_OWN_ADDR_RANDOM)) return false;
  randomAddressActive = true;
  return true;
}

void BleSpamActivity::sendNextAdvertisement() {
  const ble_spam::Type type = selectedType == ble_spam::Type::All ? ble_spam::nextType(rotationIndex++) : selectedType;
  const ble_spam::Advertisement payload = ble_spam::makeAdvertisement(type, [] { return esp_random(); });
  NimBLEAdvertisementData data;
  NimBLEAdvertising* advertising = NimBLEDevice::getAdvertising();
  const bool updated = data.addData(payload.bytes.data(), payload.size) && advertising->stop() &&
                       (type != ble_spam::Type::AppleActions || rotateAddress()) &&
                       advertising->setAdvertisementData(data) && advertising->start();
  {
    RenderLock lock;
    if (updated)
      ++updatedCount;
    else
      ++failedCount;
  }
}

void BleSpamActivity::loop() {
  State currentState;
  {
    RenderLock lock;
    currentState = state;
  }

  if (currentState == DISCLAIMER) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
      {
        RenderLock lock;
        state = MENU;
      }
      requestUpdate();
    } else if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      finish();
    }
    return;
  }

  if (currentState == MENU) {
    const bool swap = mappedInput.isNavDirectionSwapped();
    const auto next = swap ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
    const auto previous = swap ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
    const auto nextAlt = swap ? MappedInputManager::Button::Left : MappedInputManager::Button::Right;
    const auto previousAlt = swap ? MappedInputManager::Button::Right : MappedInputManager::Button::Left;
    if (mappedInput.wasReleased(next) || mappedInput.wasReleased(nextAlt)) {
      {
        RenderLock lock;
        menuIndex = ButtonNavigator::nextIndex(menuIndex, ble_spam::kTypeCount);
      }
      requestUpdate();
    }
    if (mappedInput.wasReleased(previous) || mappedInput.wasReleased(previousAlt)) {
      {
        RenderLock lock;
        menuIndex = ButtonNavigator::previousIndex(menuIndex, ble_spam::kTypeCount);
      }
      requestUpdate();
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) startBroadcasting();
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
    return;
  }

  if (currentState == STARTING) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      stopBroadcasting();
      return;
    }
    if (!radioReleased()) return;
    if (!NimBLEDevice::init("")) {
      {
        RenderLock lock;
        state = RADIO_ERROR;
      }
      requestUpdate();
      return;
    }
    bleInitialized = true;
    NimBLEDevice::getAdvertising()->setAdvertisingInterval(64);
    startedAt = millis();
    lastAdvAt = startedAt;
    lastDisplayAt = startedAt;
    {
      RenderLock lock;
      state = BROADCASTING;
    }
    sendNextAdvertisement();
    requestUpdate();
    return;
  }

  if (currentState == RADIO_ERROR) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) stopBroadcasting();
    return;
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
    stopBroadcasting();
    return;
  }
  const unsigned long now = millis();
  const unsigned long interval =
      selectedType == ble_spam::Type::AppleActions ? APPLE_ACTION_INTERVAL_MS : ADV_INTERVAL_MS;
  if ((selectedType == ble_spam::Type::All || selectedType == ble_spam::Type::AppleActions) &&
      now - lastAdvAt >= interval) {
    lastAdvAt = now;
    sendNextAdvertisement();
  }
  if (now - lastDisplayAt >= DISPLAY_INTERVAL_MS) {
    lastDisplayAt = now;
    requestUpdate();
  }
}

void BleSpamActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  renderer.clearScreen();
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_BLE_SPAM_TITLE));

  if (state == DISCLAIMER) {
    const int midY = pageHeight / 2;
    renderer.drawCenteredText(UI_12_FONT_ID, midY - 48, tr(STR_BLE_SPAM_WARNING_TITLE), true, EpdFontFamily::BOLD);
    renderer.drawCenteredText(UI_10_FONT_ID, midY - 8, tr(STR_BLE_SPAM_WARNING_LINE_1));
    renderer.drawCenteredText(UI_10_FONT_ID, midY + 22, tr(STR_BLE_SPAM_WARNING_LINE_2));
    renderer.drawCenteredText(UI_10_FONT_ID, midY + 52, tr(STR_BLE_SPAM_WARNING_LINE_3));
    const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_BLE_SPAM_CONTINUE), "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  } else if (state == MENU) {
    const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
    const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;
    recon::drawScrollList(
        renderer, contentTop, contentHeight, ble_spam::kTypeCount, listTop, menuIndex,
        [](int i) { return std::string(typeName(static_cast<ble_spam::Type>(i))); },
        [](int i) { return std::string(typeDescription(static_cast<ble_spam::Type>(i))); });
    const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), "^", "v");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  } else if (state == STARTING || state == RADIO_ERROR) {
    renderer.drawCenteredText(UI_12_FONT_ID, pageHeight / 2,
                              state == STARTING ? tr(STR_BLE_SPAM_STARTING) : tr(STR_BLE_SPAM_RADIO_ERROR));
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  } else {
    int y = metrics.topPadding + metrics.headerHeight + 55;
    renderer.drawCenteredText(UI_12_FONT_ID, y, tr(STR_BLE_SPAM_ACTIVE), true, EpdFontFamily::BOLD);
    y += 45;
    renderer.drawCenteredText(UI_10_FONT_ID, y, typeName(selectedType));
    char line[48];
    y += 45;
    snprintf(line, sizeof(line), tr(STR_BLE_SPAM_UPDATED_FORMAT), static_cast<unsigned long>(updatedCount));
    renderer.drawCenteredText(UI_10_FONT_ID, y, line);
    y += 35;
    snprintf(line, sizeof(line), tr(STR_BLE_SPAM_FAILED_FORMAT), static_cast<unsigned long>(failedCount));
    renderer.drawCenteredText(UI_10_FONT_ID, y, line);
    y += 35;
    snprintf(line, sizeof(line), tr(STR_BLE_SPAM_ELAPSED_FORMAT), (millis() - startedAt) / 1000);
    renderer.drawCenteredText(UI_10_FONT_ID, y, line);
    const auto labels = mappedInput.mapLabels(tr(STR_BLE_SPAM_STOP), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  }
  renderer.displayBuffer();
}
