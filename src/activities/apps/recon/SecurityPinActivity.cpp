#include "SecurityPinActivity.h"

#include <EpdFontFamily.h>
#include <GfxRenderer.h>
#include <HalStorage.h>
#include <I18n.h>
#include <Logging.h>
#include <mbedtls/sha256.h>

#include <cstring>
#include <memory>
#include <string>

#include "CardFiles.h"
#include "DeviceStore.h"
#include "MappedInputManager.h"
#include "NvsGuard.h"
#include "NvsFaultInject.h"
#include "PinStore.h"
#include "SdVaultRandom.h"
#include "SecurityPin.h"
#include "TotpActivity.h"
#include "activities/RenderLock.h"
#include "activities/util/KeyboardEntryActivity.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "util/ButtonNavigator.h"

bool SecurityPinActivity::s_unlocked = false;
int SecurityPinActivity::s_failCount = 0;

namespace {
namespace pin = recon::pinlock;
namespace cards = recon::cardfiles;

constexpr char NVS_NS[] = "secpin";
constexpr char LEGACY_DIR[] = "security";
constexpr char LEGACY_FILE[] = "pin.dat";

// Real storage for PinStore.h: internal flash for the record, counter and
// wipe marker; the SD card (through CardFiles.h) for tool folders, the legacy
// file and the wipe's card token.
class PinBackend final : public pin::Backend {
 public:
  recon::Io getBlob(const char* key, uint8_t* buf, size_t& len) override {
    return recon::devicestore::getBlob(NVS_NS, key, buf, len);
  }
  bool setBlob(const char* key, const uint8_t* buf, size_t len) override {
    return recon::devicestore::setBlob(NVS_NS, key, buf, len);
  }
  recon::Io getU8(const char* key, uint8_t& value) override { return recon::devicestore::getU8(NVS_NS, key, value); }
  bool setU8(const char* key, uint8_t value) override { return recon::devicestore::setU8(NVS_NS, key, value); }
  bool erase(const char* key) override { return recon::devicestore::erase(NVS_NS, key); }
  bool eraseTotp() override {
    const bool ok = TotpActivity::eraseStore();
    LOG_DBG("PIN", "wipe: authenticator erase %s", ok ? "ok" : "FAILED");
    return ok;
  }
  bool removeTree(const char* dirName) override { return cards::removeTree(cards::card(), dirName); }
  bool randomToken(uint8_t* out, size_t len) override { return recon::sdcrypt::randomBytes(out, len); }
  bool writeCardToken(const uint8_t* token, size_t len) override {
    return cards::writeRootFileVerified(cards::card(), pin::CARD_TOKEN_FILE, token, len);
  }
  recon::Io readCardToken(uint8_t* buf, size_t& len) override {
    return cards::readRootFile(cards::card(), pin::CARD_TOKEN_FILE, buf, len);
  }
  bool removeCardToken() override { return cards::removeRootFile(cards::card(), pin::CARD_TOKEN_FILE); }
  recon::Io readLegacy(uint8_t* buf, size_t& len) override {
    return cards::readFile(cards::card(), LEGACY_DIR, LEGACY_FILE, buf, len);
  }
  bool removeLegacy() override { return cards::removeFileAndEmptyParent(cards::card(), LEGACY_DIR, LEGACY_FILE); }
};
}  // namespace

// ---------------------------------------------------------------------------
// Hashing / config
// ---------------------------------------------------------------------------

void SecurityPinActivity::hashPin(const char* pin, uint8_t out[32]) {
  uint8_t h[32];
  mbedtls_sha256(reinterpret_cast<const uint8_t*>(pin), strlen(pin), h, 0);
  for (int i = 0; i < 1000; i++) mbedtls_sha256(h, 32, h, 0);
  memcpy(out, h, 32);
  memset(h, 0, sizeof(h));
}

bool SecurityPinActivity::matches(const char* pin, const uint8_t hash[32]) const {
  uint8_t h[32];
  hashPin(pin, h);
  // Constant-time compare (deliberate manual loop; must not short-circuit)
  // cppcheck-suppress useStlAlgorithm
  volatile uint8_t diff = 0;
  for (int i = 0; i < 32; i++) diff |= h[i] ^ hash[i];
  memset(h, 0, sizeof(h));
  return diff == 0;
}

void SecurityPinActivity::loadConfig() {
  PinBackend backend;
  pin::State st = pin::load(backend);
  flags = st.rec.flags;
  memcpy(pinHash, st.rec.pinHash, sizeof(pinHash));
  memcpy(duressHash, st.rec.duressHash, sizeof(duressHash));
  fromLegacy = st.fromLegacy;
  s_failCount = st.fails;
  const pin::GateAction action = pin::gateAction(st);
  pendingWipe = action == pin::GateAction::ResumeWipe;
  storageError = action == pin::GateAction::StorageError;
  if (storageError) {
    LOG_DBG("PIN", "PIN storage unreadable%s; tool menu stays locked",
            recon::nvsguard::formatRefused() ? " (boot-time NVS format refused)" : "");
  }
#ifdef WH1ZW1T_NVS_FAULT
  LOG_DBG("PIN", "TEST BUILD: %s injected into %d nvs_flash_init call(s); format refused: %s",
          recon::nvsfault::injectedName(), recon::nvsfault::injectedCalls(),
          recon::nvsguard::formatRefused() ? "yes" : "no");
#endif
  pin::clear(st.rec);
}

bool SecurityPinActivity::saveConfig() {
  pin::Record rec;
  rec.flags = flags;
  memcpy(rec.pinHash, pinHash, sizeof(pinHash));
  memcpy(rec.duressHash, duressHash, sizeof(duressHash));
  PinBackend backend;
  // NVS keeps the previous record until the new one is fully written, and the
  // write is read back in full, so an interrupted change leaves the old PIN.
  const bool ok = pin::saveRecord(backend, rec);
  pin::clear(rec);
  // The PIN now lives in internal flash; drop a card copy it came from so the
  // two can't disagree. If that fails, the next boot's migration retries it.
  if (ok && fromLegacy && backend.removeLegacy()) fromLegacy = false;
  return ok;
}

bool SecurityPinActivity::isPinEnabled() {
  PinBackend backend;
  pin::State st = pin::load(backend);
  const bool required = pin::gateRequired(st);
  pin::clear(st.rec);
  return required;
}

void SecurityPinActivity::migrateLegacyStores() {
  PinBackend backend;
  pin::Migration result = pin::Migration::NoLegacy;
  if (!pin::migrateOnBoot(backend, [] { TotpActivity::migrateLegacyStore(); }, result)) {
    // A wipe is pending (or its marker can't be read): the inserted card may
    // belong to someone else. Leave every card file alone until the gate has
    // matched the wipe to its card.
    LOG_DBG("PIN", "wipe pending or its marker unreadable; skipping legacy migration so this card stays untouched");
    return;
  }
  switch (result) {
    case pin::Migration::Imported:
      LOG_DBG("PIN", "moved the PIN record from the SD card to internal flash");
      break;
    case pin::Migration::CleanedUp:
      LOG_DBG("PIN", "removed the already-imported card copy");
      break;
    case pin::Migration::Pending:
      LOG_DBG("PIN", "PIN import or card cleanup unfinished; retrying next boot");
      break;
    case pin::Migration::Conflict:
      LOG_DBG("PIN", "card copy differs from the stored PIN; left in place");
      break;
    case pin::Migration::LegacyInvalid:
      LOG_DBG("PIN", "card copy is unreadable or malformed; tool menu stays locked");
      break;
    case pin::Migration::NoLegacy:
    default:
      break;
  }
}

recon::pinlock::WipeResult SecurityPinActivity::wipeToolData(bool resume) {
  PinBackend backend;
  LOG_DBG("PIN", "wipe: %s", resume ? "resuming" : "starting");
  const pin::WipeResult result = resume ? pin::resumeWipe(backend) : pin::startWipe(backend);
  const bool ok = result == pin::WipeResult::Done;
  LOG_DBG("PIN", "wipe: result %d (0 done, 1 not started, 2 incomplete, 3 wrong card)", static_cast<int>(result));
  if (ok) {
    flags = 0;
    memset(pinHash, 0, sizeof(pinHash));
    memset(duressHash, 0, sizeof(duressHash));
    s_failCount = 0;
    fromLegacy = false;
  } else if (result == pin::WipeResult::WrongCard) {
    LOG_DBG("PIN", "wipe started on another SD card; this card left untouched, menu stays locked");
  } else if (result == pin::WipeResult::NotStarted) {
    LOG_DBG("PIN", "couldn't record the wipe; nothing was deleted");
  } else {
    LOG_DBG("PIN", "wipe incomplete; tool menu stays locked until it finishes");
  }
  pendingWipe = false;
  if (!ok) {
    const pin::AfterWipe next = pin::afterUnfinishedWipe(backend);
    pendingWipe = next == pin::AfterWipe::Resume;
    if (next == pin::AfterWipe::Locked) {
      // Can't tell whether a wipe is pending: no more attempts this session,
      // and drop the loaded hashes so nothing can match them.
      storageError = true;
      memset(pinHash, 0, sizeof(pinHash));
      memset(duressHash, 0, sizeof(duressHash));
      LOG_DBG("PIN", "wipe marker unreadable after the attempt; locked for this session");
    }
  }
  return result;
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

bool SecurityPinActivity::hasPin() const { return (flags & recon::pinlock::FLAG_PIN_ENABLED) != 0; }

int SecurityPinActivity::menuCount() const { return hasPin() ? 4 : 1; }

void SecurityPinActivity::showMessage(const char* msg, unsigned long durationMs) {
  snprintf(msgBuf, sizeof(msgBuf), "%s", msg);
  msgUntilMs = millis() + durationMs;
  requestUpdate();
}

void SecurityPinActivity::handleListInput(int& index, int count) {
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
// Gate flow
// ---------------------------------------------------------------------------

void SecurityPinActivity::launchGatePrompt() {
  startActivityForResult(
      std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, "Enter PIN", "", MAX_PIN_LEN, InputType::Password),
      [this](const ActivityResult& result) { onGateResult(result); });
}

void SecurityPinActivity::onGateResult(const ActivityResult& result) {
  if (result.isCancelled) {
    finish();  // user backed out; stays locked
    return;
  }
  const std::string& entry = std::get<KeyboardResult>(result.data).text;
  if (entry.empty()) {
    promptArmed = true;  // re-prompt
    return;
  }

  if (hasPin() && matches(entry.c_str(), pinHash)) {
    LOG_DBG("PIN", "gate: normal PIN accepted");
    s_unlocked = true;
    PinBackend backend;
    pin::State st;
    pin::clearFailures(backend, st);
    s_failCount = 0;
    finish();
    return;
  }
  if ((flags & recon::pinlock::FLAG_DURESS_SET) && matches(entry.c_str(), duressHash)) {
    LOG_DBG("PIN", "gate: duress PIN entered");
    if (wipeToolData(false) == pin::WipeResult::Done) {
      s_unlocked = true;  // open into the now-empty tool (plausible deniability)
      finish();
    } else if (storageError) {
      // Marker unreadable: no more attempts; the loop exits after the message.
      showMessage("Storage error: locked", 2500);
    } else {
      // Nothing recorded (re-prompt), or a recorded wipe the loop resumes now.
      // Either way: locked.
      showMessage("Try again");
      promptArmed = !pendingWipe;
    }
    return;
  }

  // Wrong PIN. The count survives a reboot; if it can't be stored, no more
  // attempts this session.
  PinBackend backend;
  pin::State st;
  st.fails = s_failCount;
  const pin::WrongPin outcome = pin::onWrongPin(backend, st, flags);
  s_failCount = st.fails;
  if (outcome == pin::WrongPin::StorageLocked) {
    storageError = true;
    showMessage("Storage error: locked", 2500);
    return;  // loop finishes once the message clears; no wipe
  }
  if (outcome == pin::WrongPin::Wipe) {
    wipeToolData(false);
    finish();  // wiped or marked for retry; stays locked either way
    return;
  }
  char buf[24];
  snprintf(buf, sizeof(buf), "Wrong PIN (%d/%d)", s_failCount, recon::pinlock::MAX_FAILS);
  showMessage(buf);
  promptArmed = true;  // loop re-launches after the message clears
}

// ---------------------------------------------------------------------------
// Manage flow
// ---------------------------------------------------------------------------

void SecurityPinActivity::promptSetPin(bool forDuress) {
  startActivityForResult(
      std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, forDuress ? "New duress PIN" : "New PIN", "",
                                              MAX_PIN_LEN, InputType::Password),
      [this, forDuress](const ActivityResult& result) {
        if (result.isCancelled) return;
        const std::string& p1 = std::get<KeyboardResult>(result.data).text;
        if (static_cast<int>(p1.size()) < MIN_PIN_LEN) {
          showMessage("PIN too short (min 4)");
          return;
        }
        pendingPin = p1;
        startActivityForResult(std::make_unique<KeyboardEntryActivity>(renderer, mappedInput, "Confirm PIN", "",
                                                                       MAX_PIN_LEN, InputType::Password),
                               [this, forDuress](const ActivityResult& r2) {
                                 if (r2.isCancelled) {
                                   pendingPin.clear();
                                   return;
                                 }
                                 const std::string& p2 = std::get<KeyboardResult>(r2.data).text;
                                 if (p2 != pendingPin) {
                                   pendingPin.clear();
                                   showMessage("PINs do not match");
                                   return;
                                 }
                                 uint8_t h[32];
                                 hashPin(pendingPin.c_str(), h);
                                 pin::Record current;
                                 current.flags = flags;
                                 memcpy(current.pinHash, pinHash, sizeof(pinHash));
                                 memcpy(current.duressHash, duressHash, sizeof(duressHash));
                                 const bool clash = pin::collides(current, forDuress, h);
                                 pin::clear(current);
                                 if (clash) {
                                   memset(h, 0, sizeof(h));
                                   pendingPin.clear();
                                   showMessage(forDuress ? "Must differ from the PIN" : "Must differ from duress PIN",
                                               2500);
                                   return;
                                 }
                                 if (forDuress) {
                                   memcpy(duressHash, h, 32);
                                   flags |= recon::pinlock::FLAG_DURESS_SET;
                                 } else {
                                   memcpy(pinHash, h, 32);
                                   flags |= recon::pinlock::FLAG_PIN_ENABLED;
                                 }
                                 memset(h, 0, sizeof(h));
                                 pendingPin.clear();
                                 if (!saveConfig()) {
                                   loadConfig();  // keep the PIN that's actually stored
                                   showMessage("Couldn't save PIN");
                                   return;
                                 }
                                 showMessage(forDuress ? "Duress PIN set" : "PIN set");
                               });
      });
}

void SecurityPinActivity::handleMenuSelect() {
  if (!hasPin()) {
    promptSetPin(false);  // only item: Set PIN
    return;
  }
  switch (menuIndex) {
    case 0:  // Change PIN
      promptSetPin(false);
      break;
    case 1:  // Duress PIN: set or clear
      if (flags & recon::pinlock::FLAG_DURESS_SET) {
        flags &= static_cast<uint8_t>(~recon::pinlock::FLAG_DURESS_SET);
        memset(duressHash, 0, sizeof(duressHash));
        if (!saveConfig()) {
          loadConfig();
          showMessage("Couldn't save");
          break;
        }
        showMessage("Duress PIN cleared");
      } else {
        promptSetPin(true);
      }
      break;
    case 2:  // Toggle auto-wipe
      flags ^= recon::pinlock::FLAG_AUTO_WIPE;
      if (!saveConfig()) {
        loadConfig();
        showMessage("Couldn't save");
        break;
      }
      showMessage((flags & recon::pinlock::FLAG_AUTO_WIPE) ? "Auto-wipe ON" : "Auto-wipe OFF");
      break;
    case 3: {  // Disable PIN
      // A card copy left over from before the move would re-enable the PIN,
      // so it goes too.
      PinBackend backend;
      if (!backend.erase(pin::KEY_RECORD) || (fromLegacy && !backend.removeLegacy())) {
        loadConfig();
        showMessage("Couldn't save");
        break;
      }
      backend.erase(pin::KEY_FAILS);
      fromLegacy = false;
      flags = 0;
      memset(pinHash, 0, sizeof(pinHash));
      memset(duressHash, 0, sizeof(duressHash));
      lock();
      menuIndex = 0;
      showMessage("PIN disabled");
      break;
    }
    default:
      break;
  }
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

void SecurityPinActivity::onEnter() {
  Activity::onEnter();
  loadConfig();
  menuIndex = 0;
  pendingPin.clear();
  msgUntilMs = 0;
  msgBuf[0] = '\0';
  if (gateMode) {
    state = GATE_PROMPT;
    promptArmed = !storageError;  // launched from the first loop tick
    if (storageError) showMessage("Storage error: locked", 2500);
  } else {
    state = MENU;
    pin::Record current;
    current.flags = flags;
    memcpy(current.pinHash, pinHash, sizeof(pinHash));
    memcpy(current.duressHash, duressHash, sizeof(duressHash));
    if (pin::hasCollision(current)) showMessage("Duress = PIN: clear duress", 3000);
    pin::clear(current);
  }
  requestUpdate();
}

void SecurityPinActivity::onExit() {
  pendingPin.clear();
  Activity::onExit();
}

// ---------------------------------------------------------------------------
// Loop
// ---------------------------------------------------------------------------

void SecurityPinActivity::loop() {
  using B = MappedInputManager::Button;

  if (msgUntilMs && millis() >= msgUntilMs) {
    msgUntilMs = 0;
    msgBuf[0] = '\0';
    requestUpdate();
  }

  if (state == GATE_PROMPT) {
    if (pendingWipe) {
      // An earlier duress or auto-wipe didn't finish. Finish it before anything
      // else; on success open into the empty tool, as the duress PIN would.
      const pin::WipeResult result = wipeToolData(true);
      if (result == pin::WipeResult::Done) {
        s_unlocked = true;
        finish();
        return;
      }
      pendingWipe = false;  // don't retry in a loop; the next gate visit will
      storageError = true;  // reuse the locked-message exit below
      showMessage(result == pin::WipeResult::WrongCard ? "Insert the original card" : "Storage error: locked", 2500);
      return;
    }
    if (storageError) {
      // Locked, and no attempts until storage reads cleanly again.
      if (msgUntilMs == 0 || mappedInput.wasReleased(B::Back)) finish();
      return;
    }
    if (!hasPin()) {  // nothing to protect (defensive; HomeActivity guards this)
      s_unlocked = true;
      finish();
      return;
    }
    if (mappedInput.wasReleased(B::Back)) {
      finish();  // cancel; stays locked
      return;
    }
    if (promptArmed && msgUntilMs == 0) {
      promptArmed = false;
      launchGatePrompt();
    }
    return;
  }

  // MENU
  handleListInput(menuIndex, menuCount());
  if (mappedInput.wasReleased(B::Back)) {
    finish();
    return;
  }
  if (mappedInput.wasReleased(B::Confirm)) {
    handleMenuSelect();
  }
}

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------

void SecurityPinActivity::render(RenderLock&&) {
  renderer.clearScreen();
  if (state == GATE_PROMPT) {
    renderPrompt();
  } else {
    renderMenu();
  }
  renderer.displayBuffer();
}

void SecurityPinActivity::renderPrompt() const {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const Rect headerRect{0, metrics.topPadding, pageWidth, metrics.headerHeight};
  GUI.drawHeader(renderer, headerRect, "PIN Security", "Locked");

  const int cy = pageHeight / 2;
  renderer.drawCenteredText(UI_12_FONT_ID, cy - 20, "Enter PIN to unlock tools", true, EpdFontFamily::BOLD);
  if (msgUntilMs && millis() < msgUntilMs) {
    renderer.drawCenteredText(UI_10_FONT_ID, cy + 14, msgBuf);
  }

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}

void SecurityPinActivity::renderMenu() const {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const Rect headerRect{0, metrics.topPadding, pageWidth, metrics.headerHeight};
  const int leftPad = metrics.contentSidePadding;
  GUI.drawHeader(renderer, headerRect, "PIN Security", hasPin() ? "Manage" : "Set up");

  int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing + 6;
  const int lineH = renderer.getLineHeight(UI_10_FONT_ID) + 8;

  std::string items[4];
  int count;
  if (!hasPin()) {
    items[0] = "Set PIN";
    count = 1;
  } else {
    items[0] = "Change PIN";
    items[1] = (flags & recon::pinlock::FLAG_DURESS_SET) ? "Clear Duress PIN" : "Set Duress PIN";
    items[2] = std::string("Auto-wipe: ") + ((flags & recon::pinlock::FLAG_AUTO_WIPE) ? "ON" : "OFF");
    items[3] = "Disable PIN";
    count = 4;
  }

  for (int i = 0; i < count; i++) {
    const bool sel = i == menuIndex;
    const std::string line = (sel ? std::string("> ") : std::string("  ")) + items[i];
    renderer.drawText(UI_10_FONT_ID, leftPad, y, line.c_str(), true,
                      sel ? EpdFontFamily::BOLD : EpdFontFamily::REGULAR);
    y += lineH;
  }

  if (msgUntilMs && millis() < msgUntilMs) {
    GUI.drawPopup(renderer, msgBuf);
  }

  const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), "^", "v");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
}
