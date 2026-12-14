#pragma once

#include <cstddef>
#include <cstdint>

#include "activities/Activity.h"

// Authenticator (TOOLS): a TOTP/2FA code generator (RFC 6238, HMAC-SHA1).
// Accounts are added by entering a name and a Base32 secret; codes refresh
// every period with a countdown bar. The X4C has no battery-backed RTC, so
// codes are only valid once the clock has been set (NTP over WiFi); the code
// screen says so when the clock is unset. Base32 decode and HOTP truncation
// live in Totp.h and are unit-tested against the RFC vectors.
class TotpActivity final : public Activity {
 public:
  explicit TotpActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("Totp", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;

  // Moves a legacy /totp/totp.dat from the SD card into internal flash, then
  // deletes the card copy. Safe to call on every boot.
  static void migrateLegacyStore();
  // Erases the stored accounts (duress and auto-wipe). True when nothing is left.
  static bool eraseStore();

 private:
  enum State { ACCOUNT_LIST, SHOW_CODE, CONFIRM_DELETE, CONFIRM_RESET };
  State state = ACCOUNT_LIST;

  struct Account {
    char name[32];
    char secret[65];
    uint8_t digits;
    uint8_t period;
  };

  static constexpr int MAX_ACCOUNTS = 16;
  static_assert(sizeof(Account) == 32 + 65 + 1 + 1, "stored account layout (TotpStore.h RECORD)");

  Account accounts[MAX_ACCOUNTS] = {};
  int accountCount = 0;
  int selectedIndex = 0;
  unsigned long lastRefreshMs = 0;

  char pendingName[32] = {};  // held between the name and secret entry steps

  void loadAccounts();
  bool saveAccounts();
  void resetStore();
  bool storeWritable = true;  // false when stored accounts exist but can't be read
  void startAddAccount();

  static uint32_t generateTotp(const uint8_t* key, int keyLen, uint64_t counter, int digits);
  uint32_t currentCode() const;
  static bool clockIsSet();

  void handleListInput(int& index, int count);

  void renderList() const;
  void renderCode() const;
  void renderConfirmDelete() const;
  void renderConfirmReset() const;

  void deleteAccount(int index);
};
