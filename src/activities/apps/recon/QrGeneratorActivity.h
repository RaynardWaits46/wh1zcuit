#pragma once

#include <string>
#include <vector>

#include "activities/Activity.h"

// QR Generator (TOOLS): encode text or a URL into a QR code and render it for
// another device to scan. Frequently-used payloads (e.g. your website) can be
// saved to a short list on the SD card for quick recall. Display + a small
// bookmark list; no sensitive data.
class QrGeneratorActivity final : public Activity {
 public:
  explicit QrGeneratorActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
      : Activity("QrGenerator", renderer, mappedInput) {}

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;

 private:
  enum State { LIST, QR_DISPLAY };
  State state = LIST;

  std::string textPayload;
  std::vector<std::string> savedLinks;
  int selectedIndex = 0;

  static constexpr int MAX_LINKS = 16;
  static constexpr const char* LINKS_DIR = "/tools";
  static constexpr const char* LINKS_PATH = "/tools/qr_links.txt";

  unsigned long msgUntilMs = 0;
  char msgBuf[24] = {};

  void loadLinks();
  void saveLinks();
  void addCurrentLink();
  void promptText();
  void handleListInput(int& index, int count);
  void showMessage(const char* m, unsigned long ms = 1200);

  void renderList() const;
  void renderQr() const;
};
