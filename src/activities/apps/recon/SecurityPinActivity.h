#pragma once

#include <cstdint>
#include <string>

#include "PinStore.h"
#include "activities/Activity.h"

// PIN Security (DEFENSE): a PIN gate for the WH1ZW1T tool menu with an optional
// duress PIN and opt-in auto-wipe. Two modes:
//   gate mode    - launched by HomeActivity before opening the tool menu; just
//                  verifies the PIN and marks the session unlocked.
//   manage mode  - launched as a menu tile; set/change the PIN, set/clear a
//                  duress PIN, toggle auto-wipe, or disable protection.
// The unlock flag lives in RAM, so it persists while the device is awake and
// clears on the deep-sleep reboot (re-lock on wake). The PIN record, the
// failed-attempt count and an unfinished-wipe marker live in internal flash
// (NVS), never on the SD card, so removing or swapping the card can't skip
// the gate. The duress PIN and the auto-wipe-on-fails path erase tool data
// only (/recon, /vault, TOTP accounts, the PIN record), never books or reader
// config. Record parsing and the gate decision live in SecurityPin.h and are
// unit-tested.
class SecurityPinActivity final : public Activity {
 public:
  explicit SecurityPinActivity(GfxRenderer& renderer, MappedInputManager& mappedInput, bool gateMode = false)
      : Activity("SecurityPin", renderer, mappedInput), gateMode(gateMode) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;

  // Session-unlock state (RAM; cleared by the deep-sleep reboot on wake).
  static bool isUnlocked() { return s_unlocked; }
  static void lock() { s_unlocked = false; }

  // Whether the tool menu must go through the gate (used by HomeActivity).
  // Fails closed: an unreadable record or an unfinished wipe keeps it locked.
  static bool isPinEnabled();

  // Boot step: moves legacy /totp/totp.dat and /security/pin.dat from the SD
  // card into internal flash, then deletes the card copies. Does nothing while
  // a wipe is pending, so a card that isn't the wipe's own is never touched.
  static void migrateLegacyStores();

 private:
  enum State { GATE_PROMPT, MENU };

  const bool gateMode;
  State state = GATE_PROMPT;

  // Config (loaded from internal flash)
  uint8_t flags = 0;
  bool pendingWipe = false;   // a confirmed duress or auto-wipe didn't finish; retried first
  bool storageError = false;  // record, counter or marker unreadable: locked, no attempts
  bool fromLegacy = false;    // record still comes from the SD card (import unfinished)
  uint8_t pinHash[32] = {};
  uint8_t duressHash[32] = {};

  // Manage-menu selection
  int menuIndex = 0;

  // Transient entry state
  bool promptArmed = false;  // gate mode: (re)launch the PIN keyboard
  std::string pendingPin;    // holds first entry during set/confirm

  // Session state (RAM, static)
  static bool s_unlocked;
  static int s_failCount;

  static constexpr int MIN_PIN_LEN = 4;
  static constexpr size_t MAX_PIN_LEN = 12;

  // Timed status message
  unsigned long msgUntilMs = 0;
  char msgBuf[32] = {};
  void showMessage(const char* msg, unsigned long durationMs = 1300);

  bool hasPin() const;
  int menuCount() const;

  void loadConfig();
  bool saveConfig();
  static void hashPin(const char* pin, uint8_t out[32]);
  bool matches(const char* pin, const uint8_t hash[32]) const;
  // resume: finish a pending wipe instead of starting one.
  recon::pinlock::WipeResult wipeToolData(bool resume);

  void launchGatePrompt();
  void onGateResult(const ActivityResult& result);
  void handleMenuSelect();
  void promptSetPin(bool forDuress);

  void handleListInput(int& index, int count);

  void renderPrompt() const;
  void renderMenu() const;
};
