#include "TotpActivity.h"

#include <EpdFontFamily.h>
#include <GfxRenderer.h>
#include <HalStorage.h>
#include <I18n.h>
#include <Logging.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>
#include <time.h>

#include <cstring>
#include <memory>
#include <string>

#include "CardFiles.h"
#include "DeviceStore.h"
#include "MappedInputManager.h"
#include "Totp.h"
#include "TotpStore.h"
#include "activities/RenderLock.h"
#include "activities/util/KeyboardEntryActivity.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "util/ButtonNavigator.h"

// ---------------------------------------------------------------------------
// TOTP
// ---------------------------------------------------------------------------

uint32_t TotpActivity::generateTotp(const uint8_t* key, int keyLen, uint64_t counter, int digits) {
  uint8_t msg[8];
  for (int i = 7; i >= 0; i--) {
    msg[i] = static_cast<uint8_t>(counter & 0xFF);
    counter >>= 8;
  }
  uint8_t hmac[20];
  mbedtls_md_context_t ctx;
  mbedtls_md_init(&ctx);
  mbedtls_md_setup(&ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA1), 1);
  mbedtls_md_hmac_starts(&ctx, key, keyLen);
  mbedtls_md_hmac_update(&ctx, msg, 8);
  mbedtls_md_hmac_finish(&ctx, hmac);
  mbedtls_md_free(&ctx);
  return recon::totp::truncate(hmac, digits);
}

uint32_t TotpActivity::currentCode() const {
  if (selectedIndex < 0 || selectedIndex >= accountCount) return 0;
  const Account& acc = accounts[selectedIndex];

  uint8_t key[40];
  int keyLen = recon::totp::base32Decode(acc.secret, key, sizeof(key));
  if (keyLen <= 0) {
    memset(key, 0, sizeof(key));
    return 0;
  }
  const uint8_t period = acc.period ? acc.period : 30;
  const uint64_t counter = static_cast<uint64_t>(time(nullptr)) / period;
  const uint32_t code = generateTotp(key, keyLen, counter, acc.digits ? acc.digits : 6);

  // Wipe key material from the stack (volatile so it is not optimized away).
  volatile uint8_t* vkey = key;
  // cppcheck-suppress useStlAlgorithm
  for (size_t i = 0; i < sizeof(key); i++) vkey[i] = 0;
  return code;
}

bool TotpActivity::clockIsSet() { return time(nullptr) > 1600000000; }  // ~Sept 2020; guards unsynced 1970 clock

// ---------------------------------------------------------------------------
// Storage
// ---------------------------------------------------------------------------

namespace {
namespace store = recon::totp;

// Accounts live in internal flash (NVS), not on the SD card, so File Transfer
// and a swapped card can't reach them. Format and checks: TotpStore.h.
constexpr char NVS_NS[] = "totp";
constexpr char NVS_KEY[] = "accounts";
constexpr char LEGACY_DIR[] = "totp";
constexpr char LEGACY_FILE[] = "totp.dat";

// One static buffer for loading, saving and migrating (about 1.6 KB). Static
// rather than heap or stack: the activity stack is small, and the buffer is
// wiped after every use because it holds secrets.
uint8_t s_storeBuf[store::STORE_MAX + 1];

void wipeBuf() { mbedtls_platform_zeroize(s_storeBuf, sizeof(s_storeBuf)); }

class NvsBackend final : public store::Backend {
 public:
  recon::Io getBlob(uint8_t* buf, size_t& len) override {
    return recon::devicestore::getBlob(NVS_NS, NVS_KEY, buf, len);
  }
  bool setBlob(const uint8_t* buf, size_t len) override {
    return recon::devicestore::setBlob(NVS_NS, NVS_KEY, buf, len);
  }
  recon::Io present() override { return recon::devicestore::present(NVS_NS, NVS_KEY); }
  bool storedEquals(const uint8_t* buf, size_t len) override {
    return recon::devicestore::matches(NVS_NS, NVS_KEY, buf, len);
  }
  recon::Io readLegacy(uint8_t* buf, size_t& len) override {
    return recon::cardfiles::readFile(recon::cardfiles::card(), LEGACY_DIR, LEGACY_FILE, buf, len);
  }
  bool removeLegacy() override {
    return recon::cardfiles::removeFileAndEmptyParent(recon::cardfiles::card(), LEGACY_DIR, LEGACY_FILE);
  }
};
}  // namespace

void TotpActivity::loadAccounts() {
  memset(accounts, 0, sizeof(accounts));
  accountCount = 0;
  NvsBackend backend;
  size_t len = 0;
  int count = 0;
  const store::Load result = store::load(backend, s_storeBuf, len, count);
  storeWritable = result != store::Load::Unreadable;
  LOG_DBG("TOTP", "load: result %d (0 new, 1 ready, 2 unreadable), %d account(s)", static_cast<int>(result), count);
  if (result == store::Load::Ready) {
    memcpy(accounts, s_storeBuf + store::HEADER, static_cast<size_t>(count) * sizeof(Account));
    accountCount = count;
  } else if (result == store::Load::Unreadable) {
    LOG_DBG("TOTP", "stored accounts can't be read; changes are disabled");
  }
  wipeBuf();
}

bool TotpActivity::saveAccounts() {
  if (!storeWritable || accountCount < 0 || accountCount > MAX_ACCOUNTS) return false;
  store::writeHeader(s_storeBuf, accountCount);
  const size_t len = store::HEADER + static_cast<size_t>(accountCount) * sizeof(Account);
  memcpy(s_storeBuf + store::HEADER, accounts, len - store::HEADER);
  NvsBackend backend;
  const bool ok = backend.setBlob(s_storeBuf, len);
  wipeBuf();
  if (!ok) LOG_DBG("TOTP", "saving accounts failed");
  return ok;
}

bool TotpActivity::eraseStore() { return recon::devicestore::erase(NVS_NS, NVS_KEY); }

void TotpActivity::resetStore() {
  // Reachable only from the "can't be read" screen, after an explicit confirm.
  // Erases the stored accounts and any unimported card copy, then reloads; the
  // screen stays locked if either can't be removed.
  NvsBackend backend;
  if (eraseStore()) {
    size_t probe = 0;
    if (backend.readLegacy(s_storeBuf, probe) != recon::Io::Missing) backend.removeLegacy();
    loadAccounts();
  }
}

void TotpActivity::migrateLegacyStore() {
  NvsBackend backend;
  const store::Migration result = store::migrate(backend, s_storeBuf);
  wipeBuf();
  switch (result) {
    case store::Migration::Imported:
      LOG_DBG("TOTP", "moved accounts from the SD card to internal flash");
      break;
    case store::Migration::CleanedUp:
      LOG_DBG("TOTP", "removed the already-imported card copy");
      break;
    case store::Migration::Pending:
      LOG_DBG("TOTP", "account import or card cleanup unfinished; retrying next boot");
      break;
    case store::Migration::Conflict:
      LOG_DBG("TOTP", "card copy differs from stored accounts; left in place");
      break;
    case store::Migration::LegacyInvalid:
      LOG_DBG("TOTP", "card copy is unreadable or malformed; left in place");
      break;
    case store::Migration::NoLegacy:
    default:
      break;
  }
}

void TotpActivity::deleteAccount(int index) {
  if (index < 0 || index >= accountCount) return;
  const int tail = accountCount - 1 - index;
  if (tail > 0) memmove(&accounts[index], &accounts[index + 1], static_cast<size_t>(tail) * sizeof(Account));
  memset(&accounts[accountCount - 1], 0, sizeof(Account));
  accountCount--;
  // On a failed save, reload so the screen matches what is stored.
  if (!saveAccounts()) loadAccounts();
  if (selectedIndex > accountCount) selectedIndex = accountCount;  // list has accountCount + 1 rows (incl add)
}

// ---------------------------------------------------------------------------
// Add-account flow
// ---------------------------------------------------------------------------

void TotpActivity::startAddAccount() {
  if (accountCount >= MAX_ACCOUNTS) return;
  memset(pendingName, 0, sizeof(pendingName));

  startActivityForResult(std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, "Account name", "", 31),
                         [this](const ActivityResult& r) {
                           if (r.isCancelled) return;
                           const std::string& text = std::get<KeyboardResult>(r.data).text;
                           if (text.empty()) return;
                           strncpy(pendingName, text.c_str(), sizeof(pendingName) - 1);

                           startActivityForResult(
                               std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, "Base32 secret", "", 64),
                               [this](const ActivityResult& r2) {
                                 if (r2.isCancelled) return;
                                 if (accountCount >= MAX_ACCOUNTS) return;
                                 const std::string& sec = std::get<KeyboardResult>(r2.data).text;
                                 if (sec.empty()) return;
                                 Account acc;
                                 memset(&acc, 0, sizeof(acc));
                                 strncpy(acc.name, pendingName, sizeof(acc.name) - 1);
                                 strncpy(acc.secret, sec.c_str(), sizeof(acc.secret) - 1);
                                 acc.digits = 6;
                                 acc.period = 30;
                                 if (recon::totp::validAccount(acc.name, acc.secret, acc.digits, acc.period)) {
                                   accounts[accountCount] = acc;
                                   accountCount++;
                                   if (!saveAccounts()) loadAccounts();
                                 }
                                 memset(&acc, 0, sizeof(acc));
                               });
                         });
}

// ---------------------------------------------------------------------------
// Lifecycle / input
// ---------------------------------------------------------------------------

void TotpActivity::onEnter() {
  Activity::onEnter();
  loadAccounts();
  state = ACCOUNT_LIST;
  selectedIndex = 0;
  lastRefreshMs = 0;
  requestUpdate();
}

void TotpActivity::onExit() { Activity::onExit(); }

void TotpActivity::handleListInput(int& index, int count) {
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

void TotpActivity::loop() {
  using B = MappedInputManager::Button;

  if (state == ACCOUNT_LIST) {
    handleListInput(selectedIndex, accountCount + 1);
    if (mappedInput.wasReleased(B::Back)) {
      finish();
      return;
    }
    if (mappedInput.wasReleased(B::Confirm)) {
      if (!storeWritable) {
        state = CONFIRM_RESET;  // the only row: "Reset authenticator"
        requestUpdate();
      } else if (selectedIndex == accountCount) {
        startAddAccount();
      } else {
        state = SHOW_CODE;
        lastRefreshMs = millis();
        requestUpdate();
      }
    }
    return;
  }

  if (state == SHOW_CODE) {
    if (mappedInput.wasReleased(B::Back)) {
      state = ACCOUNT_LIST;
      requestUpdate();
      return;
    }
    if (mappedInput.wasReleased(B::Confirm) && storeWritable) {
      state = CONFIRM_DELETE;
      requestUpdate();
      return;
    }
    if (millis() - lastRefreshMs >= 1000) {
      lastRefreshMs = millis();
      requestUpdate();  // refresh code + countdown once per second
    }
    return;
  }

  if (state == CONFIRM_RESET) {
    if (mappedInput.wasReleased(B::Confirm)) {
      resetStore();
      state = ACCOUNT_LIST;
      selectedIndex = 0;
      requestUpdate();
    } else if (mappedInput.wasReleased(B::Back)) {
      state = ACCOUNT_LIST;
      requestUpdate();
    }
    return;
  }

  // CONFIRM_DELETE
  if (mappedInput.wasReleased(B::Confirm)) {
    deleteAccount(selectedIndex);
    state = ACCOUNT_LIST;
    requestUpdate();
    return;
  }
  if (mappedInput.wasReleased(B::Back)) {
    state = SHOW_CODE;
    lastRefreshMs = millis();
    requestUpdate();
  }
}

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------

void TotpActivity::render(RenderLock&&) {
  renderer.clearScreen();
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, "Authenticator");

  if (state == ACCOUNT_LIST) {
    renderList();
  } else if (state == SHOW_CODE) {
    renderCode();
  } else if (state == CONFIRM_RESET) {
    renderConfirmReset();
  } else {
    renderConfirmDelete();
  }
  renderer.displayBuffer();
}

void TotpActivity::renderList() const {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int leftPad = metrics.contentSidePadding;
  int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 6;
  const int lineH = renderer.getLineHeight(UI_10_FONT_ID) + 8;

  if (!storeWritable) {
    // Never shown as an empty list: that would invite overwriting real accounts.
    renderer.drawText(UI_10_FONT_ID, leftPad, y, "Stored accounts can't be read.", true, EpdFontFamily::BOLD);
    y += lineH;
    renderer.drawText(SMALL_FONT_ID, leftPad, y, "Nothing will be changed. Try again after a restart.");
    y += lineH;
    renderer.drawText(UI_10_FONT_ID, leftPad, y, "> Reset authenticator", true, EpdFontFamily::BOLD);
    const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    return;
  }

  const int total = accountCount + 1;
  for (int i = 0; i < total; i++) {
    const bool sel = i == selectedIndex;
    const std::string label = (i < accountCount) ? std::string(accounts[i].name) : std::string("+ Add account");
    const std::string line = (sel ? std::string("> ") : std::string("  ")) + label;
    renderer.drawText(UI_10_FONT_ID, leftPad, y, line.c_str(), true,
                      sel ? EpdFontFamily::BOLD : EpdFontFamily::REGULAR);
    y += lineH;
  }

  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}

void TotpActivity::renderCode() const {
  if (selectedIndex < 0 || selectedIndex >= accountCount) return;
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int top = metrics.topPadding + metrics.headerHeight + 20;

  renderer.drawCenteredText(UI_10_FONT_ID, top, accounts[selectedIndex].name);

  if (!clockIsSet()) {
    renderer.drawCenteredText(UI_12_FONT_ID, top + 50, "-- -- --", true, EpdFontFamily::BOLD);
    renderer.drawCenteredText(SMALL_FONT_ID, top + 92, "Clock not set - sync time over WiFi");
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Delete", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    return;
  }

  const uint32_t code = currentCode();
  char codeBuf[16];
  snprintf(codeBuf, sizeof(codeBuf), "%06lu", static_cast<unsigned long>(code));
  renderer.drawCenteredText(UI_12_FONT_ID, top + 50, codeBuf, true, EpdFontFamily::BOLD);

  const int period = accounts[selectedIndex].period ? accounts[selectedIndex].period : 30;
  const int elapsed = static_cast<int>(time(nullptr) % period);
  const int remaining = period - elapsed;
  const int barW = pageWidth - 80;
  const int barH = 12;
  const int barX = 40;
  const int barY = top + 110;
  renderer.drawRect(barX, barY, barW, barH, true);
  const int fill = (barW * remaining) / period;
  if (fill > 0) renderer.fillRect(barX, barY, fill, barH, true);

  char timeBuf[16];
  snprintf(timeBuf, sizeof(timeBuf), "%ds", remaining);
  renderer.drawCenteredText(SMALL_FONT_ID, barY + barH + 6, timeBuf);

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Delete", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}

void TotpActivity::renderConfirmDelete() const {
  if (selectedIndex < 0 || selectedIndex >= accountCount) return;
  const int pageHeight = renderer.getScreenHeight();
  const int cy = pageHeight / 2;
  renderer.drawCenteredText(UI_12_FONT_ID, cy - 24, "Delete this account?", true, EpdFontFamily::BOLD);
  renderer.drawCenteredText(UI_10_FONT_ID, cy + 6, accounts[selectedIndex].name);
  renderer.drawCenteredText(SMALL_FONT_ID, cy + 34, "This cannot be undone.");
  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Delete", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}

void TotpActivity::renderConfirmReset() const {
  const int cy = renderer.getScreenHeight() / 2;
  renderer.drawCenteredText(UI_12_FONT_ID, cy - 24, "Erase all accounts?", true, EpdFontFamily::BOLD);
  renderer.drawCenteredText(UI_10_FONT_ID, cy + 6, "The stored accounts can't be read.");
  renderer.drawCenteredText(SMALL_FONT_ID, cy + 34, "This erases them for good.");
  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Erase", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}
