#pragma once

#include <string>

#include "activities/Activity.h"

// Cipher Tools (TOOLS): classic text ciphers - ROT13, Caesar, Vigenere, XOR,
// Atbash, and Base64 encode/decode. Pick a cipher, enter text (and a key where
// needed), and view the transformed result. The transforms live in Cipher.h
// and are unit-tested against known vectors.
class CipherActivity final : public Activity {
 public:
  explicit CipherActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("Cipher", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;

 private:
  enum State { SELECT_CIPHER, RESULT };
  State state = SELECT_CIPHER;

  static constexpr int CIPHER_COUNT = 7;
  static const char* const CIPHER_NAMES[CIPHER_COUNT];

  int cipherIndex = 0;
  std::string inputText;
  std::string keyText;
  std::string result;

  bool needsKey() const;
  void computeResult();
  void startInputFlow();
  void handleListInput(int& index, int count);

  void renderSelect() const;
  void renderResult() const;
};
