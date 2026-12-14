#include "SdEncryptionActivity.h"

#include <EpdFontFamily.h>
#include <GfxRenderer.h>
#include <HalStorage.h>
#include <I18n.h>

#include <cstring>
#include <memory>
#include <new>
#include <string>

#include "MappedInputManager.h"
#include "SdVaultCrypto.h"
#include "SdVaultRandom.h"
#include "activities/RenderLock.h"
#include "activities/util/KeyboardEntryActivity.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "util/ButtonNavigator.h"

namespace {
constexpr uint8_t verifyLabel[] = "Biscuit vault passphrase v3";

struct VerifyRecord {
  uint8_t salt[16];
  uint8_t tag[32];
};

bool readRecord(VerifyRecord& record) {
  auto file = Storage.open("/vault/.encrypt_verify");
  return file && file.fileSize64() == sizeof(record) && file.read(&record, sizeof(record)) == sizeof(record);
}
}  // namespace

bool SdEncryptionActivity::saveVerifyToken(const VaultKey& key, bool replace) {
  constexpr char tmpPath[] = "/vault/.encrypt_verify.tmp";
  VerifyRecord record{};
  memcpy(record.salt, key.salt, sizeof(record.salt));
  if (!recon::sdcrypt::mac(key, verifyLabel, sizeof(verifyLabel) - 1, nullptr, record.tag)) return false;
  auto file = Storage.open(tmpPath, O_WRITE | O_CREAT | O_EXCL);
  if (!file) return false;
  const bool written = file.write(&record, sizeof(record)) == sizeof(record);
  const bool closed = file.close();
  if (written && closed &&
      (replace ? Storage.replaceFile(tmpPath, VERIFY_PATH) : Storage.rename(tmpPath, VERIFY_PATH))) {
    VerifyRecord saved{};
    return readRecord(saved) && memcmp(&record, &saved, sizeof(record)) == 0;
  }
  Storage.remove(tmpPath);
  return false;
}

bool SdEncryptionActivity::unlock(const char* pin, VaultKey& key, bool allowCreate) {
  if (!Storage.exists(VERIFY_PATH)) {
    if (allowCreate && !hasEncryptedFiles()) {
      if (!recon::sdcrypt::acceptablePassphrase(pin)) {
        showMessage(tr(STR_VAULT_PASSPHRASE_SHORT), 3000);
        return false;
      }
      if (recon::sdcrypt::randomBytes(key.salt, sizeof(key.salt)) && recon::sdcrypt::derive(pin, key) &&
          saveVerifyToken(key, false)) {
        showMessage(tr(STR_VAULT_PIN_SAVED), 3000);
        return false;
      }
    }
    // No verify file and no locked files means no vault yet; anything else means the file went missing.
    showMessage(!allowCreate && !hasEncryptedFiles() ? tr(STR_VAULT_NOT_SET) : tr(STR_VAULT_NO_VERIFY));
    return false;
  }
  VerifyRecord record{};
  if (!readRecord(record)) {
    showMessage(tr(STR_VAULT_LEGACY));
    return false;
  }
  memcpy(key.salt, record.salt, sizeof(record.salt));
  uint8_t tag[32];
  if (!recon::sdcrypt::derive(pin, key) ||
      !recon::sdcrypt::mac(key, verifyLabel, sizeof(verifyLabel) - 1, nullptr, tag) ||
      mbedtls_ct_memcmp(tag, record.tag, sizeof(tag)) != 0) {
    showMessage(tr(STR_VAULT_UNLOCK_FAILED));
    return false;
  }
  return true;
}

bool SdEncryptionActivity::transformFile(const char* path, const VaultKey& key, bool encrypt) {
  using namespace recon::sdcrypt;
  auto src = Storage.open(path);
  if (!src || src.isDirectory()) return false;
  const auto size = src.fileSize64();
  const size_t overhead = headerSize + tagSize;
  if (encrypt ? size > maxPlain : (size < overhead + 16 || size > paddedSize(maxPlain) + overhead)) return false;

  const size_t capacity = encrypt ? paddedSize(size) : size - overhead;
  const size_t recordSize = capacity + overhead;
  std::unique_ptr<uint8_t[]> plain(new (std::nothrow) uint8_t[capacity]);
  std::unique_ptr<uint8_t[]> record(new (std::nothrow) uint8_t[recordSize]);
  if (!plain || !record) return false;
  const bool read = size == 0 || src.read(encrypt ? plain.get() : record.get(), size) == static_cast<int>(size);
  const bool closed = src.close();

  // The record is bound to the plaintext file name, so swapped records fail to open.
  const char* slash = std::strrchr(path, '/');
  std::string name(slash ? slash + 1 : path);
  if (!encrypt) name.resize(name.size() - 5);

  size_t plainSize = encrypt ? size : 0;
  bool ok = read && closed;
  if (ok && encrypt) {
    uint8_t iv[16];
    ok = randomBytes(iv, sizeof(iv)) && seal(key, iv, plain.get(), plainSize, name.c_str(), record.get());
  } else if (ok) {
    ok = unseal(key, record.get(), recordSize, name.c_str(), plain.get(), plainSize);
  }
  if (ok) {
    std::string dest(path);
    if (encrypt) {
      dest += ".benc";
    } else {
      dest.resize(dest.size() - 5);
    }
    const std::string temp = dest + ".tmp";
    auto file = Storage.open(temp.c_str(), O_WRITE | O_CREAT | O_EXCL);
    ok = false;
    if (file) {
      const size_t length = encrypt ? recordSize : plainSize;
      const bool written = file.write(encrypt ? record.get() : plain.get(), length) == length;
      const bool outputClosed = file.close();
      ok = publishFile(Storage, path, temp.c_str(), dest.c_str(), written && outputClosed);
    }
  }
  mbedtls_platform_zeroize(plain.get(), capacity);
  return ok;
}

bool SdEncryptionActivity::hasEncryptedFiles() const {
  HalFile dir = Storage.open(VAULT_DIR);
  if (!dir || !dir.isDirectory()) return true;

  HalFile entry;
  while ((entry = dir.openNextFile())) {
    if (entry.isDirectory()) {
      entry.close();
      continue;
    }
    char name[256] = {};
    const auto nameLength = entry.getName(name, sizeof(name));
    entry.close();
    if (!nameLength || nameLength >= sizeof(name) - 1) return true;
    if (recon::sdcrypt::isBencName(name)) {
      dir.close();
      return true;
    }
  }
  const bool failed = dir.getError() != 0;
  return !dir.close() || failed;
}

bool SdEncryptionActivity::processAll(const VaultKey& key, bool encrypt) {
  processedFiles = 0;
  hadError = false;

  HalFile dir = Storage.open(VAULT_DIR);
  if (!dir || !dir.isDirectory()) {
    snprintf(errorMsg, sizeof(errorMsg), "Cannot open /vault/");
    hadError = true;
    return false;
  }

  int count = 0;
  bool more = false;
  totalFiles = 0;
  HalFile entry;
  while ((entry = dir.openNextFile())) {
    if (entry.isDirectory()) {
      entry.close();
      continue;
    }
    char name[256] = {};
    const auto nameLength = entry.getName(name, sizeof(name));
    entry.close();
    if (!nameLength || nameLength >= sizeof(name) - 1) {
      snprintf(errorMsg, sizeof(errorMsg), "%s", tr(STR_VAULT_LONG_NAME));
      hadError = true;
      return false;
    }
    if (recon::sdcrypt::hasTemporarySuffix(name)) {
      snprintf(errorMsg, sizeof(errorMsg), "%s", tr(STR_VAULT_TEMP));
      hadError = true;
      return false;
    }
    if (name[0] == '.') continue;
    if (encrypt ? !recon::sdcrypt::isEligibleExt(name) : !recon::sdcrypt::isBencName(name)) continue;
    if (!encrypt && !recon::sdcrypt::eligibleName(std::string_view(name, nameLength - 5))) {
      snprintf(errorMsg, sizeof(errorMsg), "%s", tr(STR_VAULT_BAD_SUFFIX));
      hadError = true;
      return false;
    }
    if (nameLength >= (encrypt ? FNAME_MAX - 5 : FNAME_MAX)) {
      snprintf(errorMsg, sizeof(errorMsg), "%s", tr(STR_VAULT_LONG_NAME));
      hadError = true;
      return false;
    }
    if (count == MAX_FILES) {
      more = true;
      continue;
    }
    snprintf(fileNames[count], FNAME_MAX, "%s", name);
    count++;
  }
  const bool scanFailed = dir.getError() != 0;
  if (!dir.close() || scanFailed) {
    snprintf(errorMsg, sizeof(errorMsg), "%s", tr(STR_VAULT_SCAN_FAILED));
    hadError = true;
    return false;
  }

  totalFiles = count;

  for (int i = 0; i < count; i++) {
    char fullPath[256];
    snprintf(fullPath, sizeof(fullPath), "%s/%s", VAULT_DIR, fileNames[i]);
    if (!transformFile(fullPath, key, encrypt)) {
      snprintf(errorMsg, sizeof(errorMsg), "Failed: %.32s", fileNames[i]);
      hadError = true;
      break;
    }
    processedFiles++;
    requestUpdate();
  }

  if (more && !hadError) {
    snprintf(errorMsg, sizeof(errorMsg), "%s", tr(STR_VAULT_MORE));
  }
  return !hadError;
}

void SdEncryptionActivity::showMessage(const char* msg, unsigned long durationMs) {
  snprintf(msgBuf, sizeof(msgBuf), "%s", msg);
  msgUntilMs = millis() + durationMs;
  requestUpdate();
}

// Change passphrase, phase 2: the current one is already verified; ask for the new one twice.
void SdEncryptionActivity::launchChangePinPhase2() {
  startActivityForResult(
      std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, "New passphrase (10+ chars)", "",
                                              recon::sdcrypt::maxPassphrase, InputType::Password),
      [this](const ActivityResult& result) {
        if (result.isCancelled) return;
        const std::string newPin = std::get<KeyboardResult>(result.data).text;
        if (!recon::sdcrypt::acceptablePassphrase(newPin)) {
          showMessage(tr(STR_VAULT_PASSPHRASE_SHORT), 3000);
          return;
        }
        startActivityForResult(
            std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, "Re-enter new passphrase", "",
                                                    recon::sdcrypt::maxPassphrase, InputType::Password),
            [this, newPin](const ActivityResult& confirm) {
              if (confirm.isCancelled) return;
              if (std::get<KeyboardResult>(confirm.data).text != newPin) {
                showMessage(tr(STR_VAULT_PASSPHRASE_MISMATCH), 3000);
                return;
              }
              VaultKey key;
              const bool saved = !hasEncryptedFiles() && recon::sdcrypt::randomBytes(key.salt, sizeof(key.salt)) &&
                                 recon::sdcrypt::derive(newPin.c_str(), key) && saveVerifyToken(key, true);
              showMessage(saved ? "Passphrase changed" : "Could not change passphrase");
            });
      });
}

void SdEncryptionActivity::handleListInput(int& index, int count) {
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

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

void SdEncryptionActivity::onEnter() {
  Activity::onEnter();
  Storage.mkdir(VAULT_DIR);  // ensure the vault exists for the user to fill
  state = MENU;
  menuIndex = 0;
  processedFiles = 0;
  totalFiles = 0;
  hadError = false;
  errorMsg[0] = '\0';
  msgBuf[0] = '\0';
  msgUntilMs = 0;
  requestUpdate();
}

void SdEncryptionActivity::loop() {
  using B = MappedInputManager::Button;

  // Clear any expired timed message
  if (msgUntilMs && millis() >= msgUntilMs) {
    msgUntilMs = 0;
    msgBuf[0] = '\0';
    requestUpdate();
  }

  if (state == MENU) {
    handleListInput(menuIndex, MENU_ITEMS);

    if (mappedInput.wasReleased(B::Back)) {
      finish();
      return;
    }

    if (mappedInput.wasReleased(B::Confirm)) {
      const int captured = menuIndex;

      if (captured == 2) {
        // Change passphrase, phase 1: verify the current one
        startActivityForResult(
            std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, "Current passphrase", "",
                                                    recon::sdcrypt::maxPassphrase, InputType::Password),
            [this](const ActivityResult& result) {
              if (result.isCancelled) return;
              const auto& pin = std::get<KeyboardResult>(result.data).text;
              if (pin.empty()) return;

              if (hasEncryptedFiles()) {
                showMessage("Decrypt files first");
                return;
              }
              VaultKey key;
              if (!unlock(pin.c_str(), key, false)) return;
              launchChangePinPhase2();
            });
        return;
      }

      // Encrypt (0) or Decrypt (1)
      startActivityForResult(
          std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, "Vault passphrase", "",
                                                  recon::sdcrypt::maxPassphrase, InputType::Password),
          [this, captured](const ActivityResult& result) {
            if (result.isCancelled) return;
            const auto& pin = std::get<KeyboardResult>(result.data).text;
            if (pin.empty()) return;

            VaultKey key;
            if (!unlock(pin.c_str(), key, captured == 0)) return;

            state = PROCESSING;
            hadError = false;
            errorMsg[0] = '\0';
            requestUpdate();

            lastOpEncrypt = captured == 0;
            processAll(key, lastOpEncrypt);
            state = DONE;
            requestUpdate();
          });
    }
    return;
  }

  if (state == DONE) {
    if (mappedInput.wasReleased(B::Back) || mappedInput.wasReleased(B::Confirm)) {
      state = MENU;
      menuIndex = 0;
      processedFiles = 0;
      totalFiles = 0;
      hadError = false;
      errorMsg[0] = '\0';
      requestUpdate();
    }
    return;
  }

  // PROCESSING: work runs synchronously inside the result handler; nothing to do.
}

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------

void SdEncryptionActivity::render(RenderLock&&) {
  renderer.clearScreen();

  switch (state) {
    case MENU:
      renderMenu();
      break;
    case PROCESSING:
      renderProcessing();
      break;
    case DONE:
      renderDone();
      break;
  }

  renderer.displayBuffer();
}

void SdEncryptionActivity::renderMenu() const {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const Rect headerRect{0, metrics.topPadding, pageWidth, metrics.headerHeight};
  const int leftPad = metrics.contentSidePadding;

  GUI.drawHeader(renderer, headerRect, "SD Encryption", "AES-256 vault");

  static constexpr const char* kLabels[MENU_ITEMS] = {"Encrypt (Lock)", "Decrypt (Unlock)", "Change passphrase"};
  static constexpr const char* kSubs[MENU_ITEMS] = {"Lock files in /vault", "Unlock .benc files",
                                                    "Update vault passphrase"};

  int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 6;
  const int lineH = renderer.getLineHeight(UI_10_FONT_ID);
  const int subH = renderer.getLineHeight(SMALL_FONT_ID);
  for (int i = 0; i < MENU_ITEMS; i++) {
    const bool sel = i == menuIndex;
    const std::string line = (sel ? std::string("> ") : std::string("  ")) + kLabels[i];
    renderer.drawText(UI_10_FONT_ID, leftPad, y, line.c_str(), true,
                      sel ? EpdFontFamily::BOLD : EpdFontFamily::REGULAR);
    y += lineH + 2;
    renderer.drawText(SMALL_FONT_ID, leftPad + 12, y, kSubs[i]);
    y += subH + 8;
  }

  if (msgUntilMs && millis() < msgUntilMs) {
    GUI.drawPopup(renderer, msgBuf);
  }

  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}

void SdEncryptionActivity::renderProcessing() const {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const Rect headerRect{0, metrics.topPadding, pageWidth, metrics.headerHeight};

  GUI.drawHeader(renderer, headerRect, "SD Encryption", "Working");

  int y = pageHeight / 2 - 40;
  const char* verb = lastOpEncrypt ? "Encrypting" : "Decrypting";
  renderer.drawCenteredText(UI_12_FONT_ID, y, verb, true, EpdFontFamily::BOLD);
  y += renderer.getLineHeight(UI_12_FONT_ID) + 16;

  if (totalFiles > 0) {
    char buf[48];
    snprintf(buf, sizeof(buf), "%d / %d files", processedFiles, totalFiles);
    renderer.drawCenteredText(UI_10_FONT_ID, y, buf);
    y += renderer.getLineHeight(UI_10_FONT_ID) + 12;

    const int barW = pageWidth - 2 * metrics.contentSidePadding;
    const int barH = 14;
    const int barX = metrics.contentSidePadding;
    renderer.drawRect(barX, y, barW, barH, true);
    int fill = static_cast<int>((static_cast<long>(processedFiles) * (barW - 2)) / totalFiles);
    if (fill > 0) renderer.fillRect(barX + 1, y + 1, fill, barH - 2, true);
  } else {
    renderer.drawCenteredText(UI_10_FONT_ID, y, "Please wait...");
  }
}

void SdEncryptionActivity::renderDone() const {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const Rect headerRect{0, metrics.topPadding, pageWidth, metrics.headerHeight};

  GUI.drawHeader(renderer, headerRect, "SD Encryption", hadError ? "Error" : "Done");

  int y = pageHeight / 2 - 60;

  if (hadError) {
    renderer.drawCenteredText(UI_12_FONT_ID, y, "Error", true, EpdFontFamily::BOLD);
    y += renderer.getLineHeight(UI_12_FONT_ID) + 12;
    renderer.drawCenteredText(UI_10_FONT_ID, y, errorMsg);
    y += renderer.getLineHeight(UI_10_FONT_ID) + 8;

    char buf[48];
    snprintf(buf, sizeof(buf), "%d / %d files processed", processedFiles, totalFiles);
    renderer.drawCenteredText(SMALL_FONT_ID, y, buf);
  } else if (totalFiles == 0) {
    renderer.drawCenteredText(UI_12_FONT_ID, y, tr(STR_VAULT_NOTHING_FOUND), true, EpdFontFamily::BOLD);
    y += renderer.getLineHeight(UI_12_FONT_ID) + 12;
    renderer.drawCenteredText(UI_10_FONT_ID, y, lastOpEncrypt ? tr(STR_VAULT_NO_PLAIN) : tr(STR_VAULT_NO_LOCKED));
  } else {
    const char* doneLabel = lastOpEncrypt ? "Encrypted" : "Decrypted";
    renderer.drawCenteredText(UI_12_FONT_ID, y, doneLabel, true, EpdFontFamily::BOLD);
    y += renderer.getLineHeight(UI_12_FONT_ID) + 12;

    char buf[48];
    snprintf(buf, sizeof(buf), "%d file(s)", processedFiles);
    renderer.drawCenteredText(UI_10_FONT_ID, y, buf);
    if (errorMsg[0]) renderer.drawCenteredText(SMALL_FONT_ID, y + renderer.getLineHeight(UI_10_FONT_ID) + 8, errorMsg);
  }

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}
