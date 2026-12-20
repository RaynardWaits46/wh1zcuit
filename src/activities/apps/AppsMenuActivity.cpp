#include "AppsMenuActivity.h"

#include <EpdFontFamily.h>
#include <I18n.h>

#include <cstdio>
#include <memory>
#include <vector>

#include "AppCategoryActivity.h"
#include "MappedInputManager.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "offense/BleSpamActivity.h"
#include "offense/CaptivePortalActivity.h"
#include "recon/ApHistoryActivity.h"
#include "recon/BleProximityActivity.h"
#include "recon/BleScannerActivity.h"
#include "recon/CipherActivity.h"
#include "recon/CrowdDensityActivity.h"
#include "recon/DeauthDetectorActivity.h"
#include "recon/DeautherActivity.h"
#include "recon/DeviceFingerprintActivity.h"
#include "recon/DnsLookupActivity.h"
#include "recon/GhostActivity.h"
#include "recon/HostScannerActivity.h"
#include "recon/HttpClientActivity.h"
#include "recon/MdnsBrowserActivity.h"
#include "recon/NetworkChangeActivity.h"
#include "recon/NetworkGuardActivity.h"
#include "recon/NetworkMonitorActivity.h"
#include "recon/PacketMonitorActivity.h"
#include "recon/PerimeterWatchActivity.h"
#include "recon/PhoneTetherActivity.h"
#include "recon/PingActivity.h"
#include "recon/ProbeSnifferActivity.h"
#include "recon/QrGeneratorActivity.h"
#include "recon/SdEncryptionActivity.h"
#include "recon/SecurityPinActivity.h"
#include "recon/SecuritySweepActivity.h"
#include "recon/SignalTriangulationActivity.h"
#include "recon/TotpActivity.h"
#include "recon/TrackerDetectorActivity.h"
#include "recon/VendorOuiActivity.h"
#include "recon/WardrivingActivity.h"
#include "recon/WifiHeatMapActivity.h"
#include "recon/WifiScannerActivity.h"

namespace {

struct CategoryInfo {
  const char* name;
  const char* subtitle;
  bool ready;  // false = all entries are placeholders for now
};

// 2x4 grid, row-major. Index order here MUST match the switch in
// openCategory(). ready=false marks a placeholder category (shown with a
// "soon" tag) whose apps arrive in a later milestone.
// i18n: category names/subtitles and the new app names below are English
// literals for this shell milestone; they get STR_* keys when the apps ship.
constexpr CategoryInfo kCategories[AppsMenuActivity::ITEM_COUNT] = {
    {"RECON", "Scan & monitor", true},   {"OFFENSE", "Active testing", true},   {"DEFENSE", "Detect & protect", true},
    {"COMMS", "Chat & share", false},    {"TOOLS", "Utilities", true},          {"GAMES", "Play", false},
    {"READER", "Books & library", true}, {"SETTINGS", "System & config", true},
};

}  // namespace

void AppsMenuActivity::onEnter() {
  Activity::onEnter();
  selectorIndex = 0;
  requestUpdate();
}

void AppsMenuActivity::loop() {
  // Front Left/Right walk columns, side Up/Down walk rows; both axes wrap.
  if (mappedInput.wasReleased(MappedInputManager::Button::Right)) {
    int col = getCol(), row = getRow();
    if (++col >= COLS) {
      col = 0;
      row = (row + 1) % ROWS;
    }
    selectorIndex = row * COLS + col;
    requestUpdate();
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Left)) {
    int col = getCol(), row = getRow();
    if (--col < 0) {
      col = COLS - 1;
      row = (row - 1 + ROWS) % ROWS;
    }
    selectorIndex = row * COLS + col;
    requestUpdate();
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Down)) {
    const int col = getCol();
    const int row = (getRow() + 1) % ROWS;
    selectorIndex = row * COLS + col;
    requestUpdate();
  }
  if (mappedInput.wasReleased(MappedInputManager::Button::Up)) {
    const int col = getCol();
    const int row = (getRow() - 1 + ROWS) % ROWS;
    selectorIndex = row * COLS + col;
    requestUpdate();
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    openCategory(selectorIndex);
    return;
  }

  // Back returns to the reading home that pushed this dashboard.
  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
    finish();
  }
}

void AppsMenuActivity::openCategory(int index) {
  using Entry = AppCategoryActivity::AppEntry;
  std::vector<Entry> entries;
  entries.reserve(15);  // cold path, bounded; avoids push_back reallocation
  const char* title = kCategories[index].name;

  // Wired entries reuse the existing tr() keys (same destinations as Home);
  // brand-new strings with no key stay English literals for this milestone.
  switch (index) {
    case 6:  // READER — wired to existing CrossPoint screens
      entries.push_back(AppCategoryActivity::App("Open Book", "Browse and open an ebook", Folder,
                                                 [] { activityManager.goToFileBrowser(); }));
      entries.push_back(AppCategoryActivity::App(tr(STR_LIBRARY), "Your indexed book collection", Library,
                                                 [] { activityManager.goToLibrary(); }));
      entries.push_back(AppCategoryActivity::App(tr(STR_OPDS_BROWSER), "Download books from OPDS servers", Book,
                                                 [] { activityManager.goToBrowser(); }));
      break;
    case 7:  // SETTINGS — wired to existing CrossPoint screens
      entries.push_back(AppCategoryActivity::App(tr(STR_SETTINGS_TITLE), "Display, reader, controls, system", Settings,
                                                 [] { activityManager.goToSettings(); }));
      entries.push_back(AppCategoryActivity::App(tr(STR_FILE_TRANSFER), "Upload/download over WiFi or USB", Transfer,
                                                 [] { activityManager.goToFileTransfer(); }));
      entries.push_back(AppCategoryActivity::Soon("Device Info", "Chip, flash, RAM, firmware", Settings));
      break;
    case 0:  // RECON (milestone 3)
      entries.push_back(AppCategoryActivity::App("WiFi Scanner", "APs, signal, channels", Wifi, [this] {
        activityManager.pushActivity(std::make_unique<WifiScannerActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App("WiFi Heat Map", "Survey RSSI to CSV", Wifi, [this] {
        activityManager.pushActivity(std::make_unique<WifiHeatMapActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(tr(STR_BLE_SCANNER), "Nearby Bluetooth devices", Hotspot, [this] {
        activityManager.pushActivity(std::make_unique<BleScannerActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(tr(STR_BLE_PROXIMITY), "Live BLE signal strength", Hotspot, [this] {
        activityManager.pushActivity(std::make_unique<BleProximityActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(tr(STR_CROWD_DENSITY), tr(STR_CROWD_DENSITY_DESC), Wifi, [this] {
        activityManager.pushActivity(std::make_unique<CrowdDensityActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App("Packet Monitor", "WiFi frames + PCAP export", Wifi, [this] {
        activityManager.pushActivity(std::make_unique<PacketMonitorActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App("Deauth Detector", "Watch for deauth spikes", Wifi, [this] {
        activityManager.pushActivity(std::make_unique<DeauthDetectorActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App("Probe Sniffer", "Probe requests by MAC/SSID", Wifi, [this] {
        activityManager.pushActivity(std::make_unique<ProbeSnifferActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App("Device Fingerprint", "Guess devices from probes", Wifi, [this] {
        activityManager.pushActivity(std::make_unique<DeviceFingerprintActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(tr(STR_VENDOR_OUI), tr(STR_VENDOR_OUI_DESC), Wifi, [this] {
        activityManager.pushActivity(std::make_unique<VendorOuiActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(tr(STR_AP_HISTORY_TITLE), tr(STR_AP_HISTORY_DESC), Wifi, [this] {
        activityManager.pushActivity(std::make_unique<ApHistoryActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(
          tr(STR_NETWORK_CHANGE_TITLE), tr(STR_NETWORK_CHANGE_DESC), Wifi,
          [this] { activityManager.pushActivity(std::make_unique<NetworkChangeActivity>(renderer, mappedInput)); }));
      entries.push_back(AppCategoryActivity::App(tr(STR_PERIMETER_TITLE), tr(STR_PERIMETER_DESC), Wifi, [this] {
        activityManager.pushActivity(std::make_unique<PerimeterWatchActivity>(renderer, mappedInput));
      }));
      {
#ifdef FREEINK_DEVICE_X4CLASSIC
        const char* wardriveDescription = tr(STR_WARDRIVE_GO_DESC);
#else
        const char* wardriveDescription = tr(STR_WARDRIVE_DESC);
#endif
        entries.push_back(AppCategoryActivity::App(tr(STR_WARDRIVE_TITLE), wardriveDescription, Wifi, [this] {
          activityManager.pushActivity(std::make_unique<WardrivingActivity>(renderer, mappedInput));
        }));
      }
      entries.push_back(
          AppCategoryActivity::App(tr(STR_SIGNAL_TRIANGULATION), "Locate an AP by signal strength", Wifi, [this] {
            activityManager.pushActivity(std::make_unique<SignalTriangulationActivity>(renderer, mappedInput));
          }));
      break;
    case 1:  // OFFENSE (milestone 5+, disclaimer-gated)
      entries.push_back(AppCategoryActivity::App(
          tr(STR_HOST_SCANNER), "Sweep the LAN for hosts and open ports", Wifi,
          [this] { activityManager.pushActivity(std::make_unique<HostScannerActivity>(renderer, mappedInput)); }));
      entries.push_back(AppCategoryActivity::App(tr(STR_DEAUTHER_TITLE), tr(STR_DEAUTHER_DESC), Wifi, [this] {
        activityManager.pushActivity(std::make_unique<DeautherActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(
          tr(STR_CAPTIVE_PORTAL_TITLE), tr(STR_CAPTIVE_PORTAL_DESC), Wifi,
          [this] { activityManager.pushActivity(std::make_unique<CaptivePortalActivity>(renderer, mappedInput)); }));
      entries.push_back(AppCategoryActivity::App(tr(STR_BLE_SPAM_TITLE), tr(STR_BLE_SPAM_DESC), Hotspot, [this] {
        activityManager.pushActivity(std::make_unique<BleSpamActivity>(renderer, mappedInput));
      }));
      break;
    case 2:  // DEFENSE (milestone 4+)
      entries.push_back(AppCategoryActivity::App(tr(STR_GHOST_MODE), "MAC randomize, RF kill, wipe", Settings, [this] {
        activityManager.pushActivity(std::make_unique<GhostActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(
          tr(STR_TRACKER_DETECTOR), "Spot trackers following you", Hotspot,
          [this] { activityManager.pushActivity(std::make_unique<TrackerDetectorActivity>(renderer, mappedInput)); }));
      entries.push_back(AppCategoryActivity::App(
          tr(STR_NETWORK_MONITOR), "Rogue APs and evil-twin watch", Wifi,
          [this] { activityManager.pushActivity(std::make_unique<NetworkMonitorActivity>(renderer, mappedInput)); }));
      entries.push_back(AppCategoryActivity::App(tr(STR_NETWORK_GUARD), "Is this network safe?", Wifi, [this] {
        activityManager.pushActivity(std::make_unique<NetworkGuardActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(tr(STR_SECURITY_SWEEP), "Counter-surveillance sweep", Hotspot, [this] {
        activityManager.pushActivity(std::make_unique<SecuritySweepActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(tr(STR_SD_ENCRYPTION), "AES-256 encrypt vault files", Folder, [this] {
        activityManager.pushActivity(std::make_unique<SdEncryptionActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(tr(STR_PIN_SECURITY), "PIN-lock the tool menu", Settings, [this] {
        activityManager.pushActivity(std::make_unique<SecurityPinActivity>(renderer, mappedInput));
      }));
      break;
    case 3:  // COMMS (milestone 5)
      entries.push_back(AppCategoryActivity::Soon("Mesh Chat", "ESP-NOW text chat, no WiFi", Transfer));
      entries.push_back(AppCategoryActivity::App(
          tr(STR_PHONE_TETHER), "Proximity alarm for a BLE device", Hotspot,
          [this] { activityManager.pushActivity(std::make_unique<PhoneTetherActivity>(renderer, mappedInput)); }));
      break;
    case 4:  // TOOLS (later milestones)
      entries.push_back(AppCategoryActivity::App(tr(STR_TOTP), "TOTP 2FA code generator", Recent, [this] {
        activityManager.pushActivity(std::make_unique<TotpActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(tr(STR_CIPHER), "Classic text ciphers", Plugins, [this] {
        activityManager.pushActivity(std::make_unique<CipherActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(tr(STR_DNS_LOOKUP), "Resolve a hostname to IP", Wifi, [this] {
        activityManager.pushActivity(std::make_unique<DnsLookupActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(tr(STR_PING), "TCP reachability test", Wifi, [this] {
        activityManager.pushActivity(std::make_unique<PingActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(tr(STR_HTTP_CLIENT), "GET a URL, view the response", Transfer, [this] {
        activityManager.pushActivity(std::make_unique<HttpClientActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(tr(STR_QR_GENERATOR), "Encode text/URL to a QR code", Blocks, [this] {
        activityManager.pushActivity(std::make_unique<QrGeneratorActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::App(tr(STR_MDNS_BROWSER), "Discover LAN mDNS services", Wifi, [this] {
        activityManager.pushActivity(std::make_unique<MdnsBrowserActivity>(renderer, mappedInput));
      }));
      entries.push_back(AppCategoryActivity::Soon("Calculator", "Basic calculator", Blocks));
      entries.push_back(AppCategoryActivity::Soon("Clock", "Clock / stopwatch / timer", Recent));
      break;
    case 5:  // GAMES (later milestones)
      entries.push_back(AppCategoryActivity::Soon("Minesweeper", "Classic minesweeper", File));
      entries.push_back(AppCategoryActivity::Soon("Snake", "Classic snake game", File));
      break;
    default:
      break;
  }

  if (entries.empty()) {
    entries.push_back(AppCategoryActivity::Soon("No apps yet", "Ported in a later milestone", File));
  }

  activityManager.pushActivity(std::make_unique<AppCategoryActivity>(renderer, mappedInput, title, std::move(entries)));
}

void AppsMenuActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();

  renderer.clearScreen();

  const int headerY = metrics.topPadding;
  GUI.drawHeader(renderer, Rect{0, headerY, pageWidth, metrics.headerHeight}, "Apps", "8 categories");

  constexpr int sidePad = 14;
  constexpr int tileGap = 6;
  const int gridTop = headerY + metrics.headerHeight + metrics.verticalSpacing;
  const int gridBottom = pageHeight - metrics.buttonHintsHeight - metrics.verticalSpacing;
  const int gridHeight = gridBottom - gridTop;

  const int tileW = (pageWidth - sidePad * 2 - tileGap * (COLS - 1)) / COLS;
  const int tileH = (gridHeight - tileGap * (ROWS - 1)) / ROWS;

  for (int i = 0; i < ITEM_COUNT; ++i) {
    const int row = i / COLS;
    const int col = i % COLS;
    const int x = sidePad + col * (tileW + tileGap);
    const int y = gridTop + row * (tileH + tileGap);
    drawTile(i, x, y, tileW, tileH, i == selectorIndex);
  }

  const auto labels = mappedInput.mapLabels(tr(STR_BACK), tr(STR_SELECT), "<", ">");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);

  renderer.displayBuffer();
}

void AppsMenuActivity::drawTile(int index, int x, int y, int w, int h, bool selected) const {
  if (selected) {
    renderer.fillRect(x, y, w, h, true);
  } else {
    renderer.drawRect(x, y, w, h, true);
  }
  // Text is drawn in the opposite ink of the tile fill so it stays legible.
  const bool ink = !selected;

  constexpr int pad = 10;
  const CategoryInfo& cat = kCategories[index];

  int textY = y + pad;
  renderer.drawText(UI_12_FONT_ID, x + pad, textY, cat.name, ink, EpdFontFamily::BOLD);
  textY += renderer.getLineHeight(UI_12_FONT_ID) + 2;
  renderer.drawText(SMALL_FONT_ID, x + pad, textY, cat.subtitle, ink);

  // "soon" tag, bottom-right, for not-yet-ported categories.
  if (!cat.ready) {
    const char* tag = "soon";
    const int tagW = renderer.getTextWidth(SMALL_FONT_ID, tag);
    const int tagY = y + h - pad - renderer.getLineHeight(SMALL_FONT_ID);
    renderer.drawText(SMALL_FONT_ID, x + w - pad - tagW, tagY, tag, ink);
  }
}
