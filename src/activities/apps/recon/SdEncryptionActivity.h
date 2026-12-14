#pragma once

#include <cstdint>

#include "activities/Activity.h"

namespace recon::sdcrypt {
struct VaultKey;
}

class SdEncryptionActivity final : public Activity {
 public:
  explicit SdEncryptionActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("SdEncryption", renderer, mappedInput) {}

  void onEnter() override;
  void loop() override;
  void render(RenderLock&&) override;

 private:
  enum State { MENU, PROCESSING, DONE };
  State state = MENU;

  int menuIndex = 0;
  static constexpr int MENU_ITEMS = 3;  // Encrypt, Decrypt, Change passphrase

  // Progress tracking (set during blocking processing)
  int processedFiles = 0;
  int totalFiles = 0;
  bool lastOpEncrypt = true;  // true=encrypt, false=decrypt
  bool hadError = false;
  char errorMsg[48] = {};

  // Vault paths and on-disk format
  static constexpr const char* VAULT_DIR = "/vault";
  static constexpr const char* VERIFY_PATH = "/vault/.encrypt_verify";
  // File-name collection buffers kept as members so the deep result-handler
  // call chain does not put ~4 KB on the stack.
  static constexpr int MAX_FILES = 32;
  static constexpr int FNAME_MAX = 128;
  char fileNames[MAX_FILES][FNAME_MAX] = {};

  using VaultKey = recon::sdcrypt::VaultKey;
  bool unlock(const char* pin, VaultKey& key, bool allowCreate);
  bool saveVerifyToken(const VaultKey& key, bool replace);
  bool processAll(const VaultKey& key, bool encrypt);
  bool transformFile(const char* path, const VaultKey& key, bool encrypt);

  // True if any .benc files exist in the vault
  bool hasEncryptedFiles() const;

  // Timed status message
  unsigned long msgUntilMs = 0;
  char msgBuf[48] = {};
  void showMessage(const char* msg, unsigned long durationMs = 1400);

  void renderMenu() const;
  void renderProcessing() const;
  void renderDone() const;

  void launchChangePinPhase2();
  void handleListInput(int& index, int count);
};
