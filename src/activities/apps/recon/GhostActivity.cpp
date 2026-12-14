#include "GhostActivity.h"

#include <EpdFontFamily.h>
#include <HalStorage.h>
#include <I18n.h>
#include <WiFi.h>
#include <esp_mac.h>
#include <esp_random.h>
#include <esp_wifi.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "CardFiles.h"
#include "MappedInputManager.h"
#include "activities/RenderLock.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "util/ButtonNavigator.h"

namespace {
constexpr const char* kConfigDir = "/recon";
constexpr const char* kConfigPath = "/recon/ghost.cfg";
constexpr const char* kReconDirName = "recon";  // /recon; CardFiles.h takes top-level names

const char* kActions[] = {"RF Kill (WiFi off)", "Quick Wipe (erase SD data)", "Randomize MAC", "Settings"};
}  // namespace

// ---- persistence ----

void GhostActivity::loadConfig() {
  deadManEnabled = false;
  deadManMinutes = 30;
  std::string contents;
  if (!Storage.exists(kConfigPath)) return;
  if (!Storage.readFileToString("GHOST", kConfigPath, 128, contents)) return;
  if (contents.find("DEADMAN=1") != std::string::npos) deadManEnabled = true;
  const auto pos = contents.find("MINUTES=");
  if (pos != std::string::npos) {
    const int m = atoi(contents.c_str() + pos + 8);
    if (m == 5 || m == 15 || m == 30 || m == 60) deadManMinutes = static_cast<uint16_t>(m);
  }
}

void GhostActivity::saveConfig() {
  Storage.mkdir(kConfigDir, true);
  char buf[48];
  snprintf(buf, sizeof(buf), "DEADMAN=%d\nMINUTES=%u\n", deadManEnabled ? 1 : 0, static_cast<unsigned>(deadManMinutes));
  Storage.writeFile(kConfigPath, String(buf));
}

// ---- MAC ----

void GhostActivity::readMac() {
  uint8_t mac[6] = {};
  esp_read_mac(mac, ESP_MAC_WIFI_STA);  // eFuse read, no radio bring-up needed
  snprintf(macStr, sizeof(macStr), "%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

void GhostActivity::randomizeMac() {
  uint8_t mac[6];
  esp_fill_random(mac, sizeof(mac));
  recon::ghost::makeLocallyAdministered(mac);
  WiFi.mode(WIFI_STA);  // the MAC can only be applied with the STA interface up
  esp_wifi_set_mac(WIFI_IF_STA, mac);
  uint8_t actual[6] = {};
  if (esp_wifi_get_mac(WIFI_IF_STA, actual) == ESP_OK) std::memcpy(mac, actual, sizeof(mac));
  snprintf(macStr, sizeof(macStr), "%02X:%02X:%02X:%02X:%02X:%02X", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
  rfKilled = false;
}

// ---- actions ----

void GhostActivity::executeRfKill() {
  WiFi.disconnect(true, false);
  WiFi.mode(WIFI_OFF);
  rfKilled = true;
  readMac();  // reverts the display to the hardware MAC now that the radio is down
}

void GhostActivity::executeQuickWipe() {
  // Done only when /recon verifiably lists as gone (CardFiles.h). On failure
  // the dead-man settings stay as they are, so the timer fires again, and the
  // dashboard says the wipe is incomplete.
  wipeIncomplete = !recon::cardfiles::removeTree(recon::cardfiles::card(), kReconDirName);
  if (wipeIncomplete) return;
  deadManEnabled = false;  // the wipe clears persisted config too, so reset to defaults
  deadManMinutes = 30;
}

void GhostActivity::checkDeadMan() {
  if (!deadManEnabled) return;
  const unsigned long timeoutMs = static_cast<unsigned long>(deadManMinutes) * 60000UL;
  if (recon::ghost::deadManExpired(lastInput, millis(), timeoutMs)) {
    executeQuickWipe();
    executeRfKill();
    lastInput = millis();  // re-arm so it does not fire every tick
  }
}

// ---- lifecycle ----

void GhostActivity::onEnter() {
  Activity::onEnter();
  loadConfig();
  lastInput = millis();
  rfKilled = false;
  readMac();
  state = DASHBOARD;
  dashIndex = 0;
  requestUpdate();
}

// ---- input ----

void GhostActivity::handleListInput(int& index, int count) {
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

void GhostActivity::loop() {
  // Any input resets the dead-man timer.
  using B = MappedInputManager::Button;
  if (mappedInput.wasReleased(B::Confirm) || mappedInput.wasReleased(B::Back) || mappedInput.wasReleased(B::Up) ||
      mappedInput.wasReleased(B::Down) || mappedInput.wasReleased(B::Left) || mappedInput.wasReleased(B::Right)) {
    lastInput = millis();
  }
  checkDeadMan();

  if (millis() - lastDisplayMs >= DISPLAY_INTERVAL_MS) {
    lastDisplayMs = millis();
    requestUpdate();  // refresh the dead-man countdown
  }

  switch (state) {
    case DASHBOARD:
      handleListInput(dashIndex, DASH_ACTIONS);
      if (mappedInput.wasReleased(B::Confirm)) {
        switch (dashIndex) {
          case 0:
            state = CONFIRM_RF_KILL;
            break;
          case 1:
            state = CONFIRM_WIPE;
            break;
          case 2:
            randomizeMac();
            break;
          case 3:
            state = CONFIG_VIEW;
            settingIndex = 0;
            break;
        }
        requestUpdate();
      }
      if (mappedInput.wasReleased(B::Back)) finish();
      return;

    case CONFIG_VIEW:
      handleListInput(settingIndex, SETTING_COUNT);
      if (mappedInput.wasReleased(B::Confirm)) {
        if (settingIndex == 0) {
          deadManEnabled = !deadManEnabled;
          if (deadManEnabled) lastInput = millis();
        } else {
          deadManMinutes = recon::ghost::nextDeadManMinutes(deadManMinutes);
        }
        saveConfig();
        requestUpdate();
      }
      if (mappedInput.wasReleased(B::Back)) {
        state = DASHBOARD;
        requestUpdate();
      }
      return;

    case CONFIRM_RF_KILL:
      if (mappedInput.wasReleased(B::Confirm)) {
        executeRfKill();
        state = DASHBOARD;
        requestUpdate();
      }
      if (mappedInput.wasReleased(B::Back)) {
        state = DASHBOARD;
        requestUpdate();
      }
      return;

    case CONFIRM_WIPE:
      if (mappedInput.wasReleased(B::Confirm)) {
        executeQuickWipe();
        state = DASHBOARD;
        requestUpdate();
      }
      if (mappedInput.wasReleased(B::Back)) {
        state = DASHBOARD;
        requestUpdate();
      }
      return;
  }
}

// ---- render ----

void GhostActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const Rect headerRect{0, metrics.topPadding, pageWidth, metrics.headerHeight};
  const int leftPad = metrics.contentSidePadding;
  const int lineH = renderer.getLineHeight(UI_10_FONT_ID) + 8;

  renderer.clearScreen();

  if (state == CONFIRM_RF_KILL || state == CONFIRM_WIPE) {
    const bool wipe = state == CONFIRM_WIPE;
    GUI.drawHeader(renderer, headerRect, "Ghost Mode", wipe ? "Confirm wipe" : "Confirm RF kill");
    const int cy = pageHeight / 2;
    if (wipe) {
      renderer.drawCenteredText(UI_12_FONT_ID, cy - 24, "Erase ALL captured data?", true, EpdFontFamily::BOLD);
      renderer.drawCenteredText(UI_10_FONT_ID, cy + 10, "This cannot be undone.");
    } else {
      renderer.drawCenteredText(UI_12_FONT_ID, cy - 24, "Turn the WiFi radio off?", true, EpdFontFamily::BOLD);
      renderer.drawCenteredText(UI_10_FONT_ID, cy + 10, "Stops all WiFi activity.");
    }
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Confirm", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == CONFIG_VIEW) {
    GUI.drawHeader(renderer, headerRect, "Ghost Mode", "Settings");
    int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 6;
    char row[48];
    snprintf(row, sizeof(row), "Dead-man switch: %s", deadManEnabled ? "ON" : "OFF");
    renderer.drawText(UI_10_FONT_ID, leftPad, y, settingIndex == 0 ? (std::string("> ") + row).c_str() : row);
    y += lineH;
    snprintf(row, sizeof(row), "Dead-man timer: %u min", static_cast<unsigned>(deadManMinutes));
    renderer.drawText(UI_10_FONT_ID, leftPad, y, settingIndex == 1 ? (std::string("> ") + row).c_str() : row);
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Change", "^", "v");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  // DASHBOARD
  GUI.drawHeader(renderer, headerRect, "Ghost Mode", "Stealth & opsec");
  int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 4;
  char buf[48];
  snprintf(buf, sizeof(buf), "MAC: %s%s", macStr, rfKilled ? "  (RF off)" : "");
  renderer.drawText(SMALL_FONT_ID, leftPad, y, buf);
  y += renderer.getLineHeight(SMALL_FONT_ID) + 2;
  if (deadManEnabled) {
    snprintf(buf, sizeof(buf), "Dead-man: ON (%u min)", static_cast<unsigned>(deadManMinutes));
  } else {
    snprintf(buf, sizeof(buf), "Dead-man: OFF");
  }
  renderer.drawText(SMALL_FONT_ID, leftPad, y, buf);
  y += renderer.getLineHeight(SMALL_FONT_ID) + 2;
  if (wipeIncomplete) {
    renderer.drawText(SMALL_FONT_ID, leftPad, y, "Wipe incomplete: check the SD card", true, EpdFontFamily::BOLD);
    y += renderer.getLineHeight(SMALL_FONT_ID) + 2;
  }
  y += 8;

  for (int i = 0; i < DASH_ACTIONS; i++) {
    const bool sel = i == dashIndex;
    const std::string line = (sel ? std::string("> ") : std::string("  ")) + kActions[i];
    renderer.drawText(UI_10_FONT_ID, leftPad, y, line.c_str(), true,
                      sel ? EpdFontFamily::BOLD : EpdFontFamily::REGULAR);
    y += lineH;
  }

  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
