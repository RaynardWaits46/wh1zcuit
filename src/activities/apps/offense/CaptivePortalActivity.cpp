#include "CaptivePortalActivity.h"

#include <BlePageTurner.h>
#include <DNSServer.h>
#include <EpdFontFamily.h>
#include <HalStorage.h>
#include <I18n.h>
#include <WiFi.h>
#include <esp_random.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
#include <utility>

#include "CaptivePortalLogic.h"
#include "Logging.h"
#include "MappedInputManager.h"
#include "Memory.h"
#include "activities/RenderLock.h"
#include "activities/apps/recon/ReconCsv.h"
#include "activities/apps/recon/ReconListView.h"
#include "activities/util/KeyboardEntryActivity.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "util/ButtonNavigator.h"

namespace {

constexpr char kDefaultSsid[] = "CrossPoint Lab";
constexpr uint8_t kApChannel = 1;
constexpr uint8_t kMaxClients = 4;
constexpr unsigned long kStatusRefreshMs = 10000;
constexpr char kBuiltinTemplate[] = "(Built-in demo page)";
constexpr char kPortalDirectory[] = "/recon/portals";
constexpr char kDemoLogPath[] = "/recon/captive_portal_demo.csv";
constexpr char kDemoCsvHeader[] = "timestamp_ms,ssid,test_username,test_passphrase";
constexpr char kCustomLogPath[] = "/recon/captive_portal_custom.csv";
constexpr char kCustomCsvHeader[] = "submission_id,record_type,timestamp_ms,ssid,template,field_name,field_value";
constexpr size_t kMaxTemplates = 17;
constexpr size_t kMaxTemplateBytes = 65536;

}  // namespace

CaptivePortalActivity::CaptivePortalActivity(GfxRenderer& renderer, MappedInputManager& mappedInput)
    : Activity("CaptivePortal", renderer, mappedInput) {}

CaptivePortalActivity::~CaptivePortalActivity() = default;

bool CaptivePortalActivity::radioReleased() const {
  const bleturner::Status status = bleturner::status();
  if (!status.compiledIn) return true;
  return !status.running && !status.starting && !status.stopping && !status.connecting;
}

void CaptivePortalActivity::onEnter() {
  Activity::onEnter();
  {
    RenderLock lock;
    state = INTRO;
    submissionCount = 0;
    clientCount = 0;
  }
  templates.clear();
  templates.reserve(kMaxTemplates);
  selectedTemplate = kBuiltinTemplate;
  apSsid = kDefaultSsid;
  selectorIndex = 0;
  listTop = 0;
  wifiStarted = false;
  radioClaimed = false;
  apIp[0] = '\0';
  lastStatusUpdateAt = 0;
  if (!Storage.ensureDirectoryExists("/recon") || !Storage.ensureDirectoryExists(kPortalDirectory)) {
    LOG_ERR("PORTAL", "Could not prepare template directory");
    {
      RenderLock lock;
      state = STORAGE_ERROR;
    }
    requestUpdate();
    return;
  }
  loadTemplates();
  requestUpdate();
}

void CaptivePortalActivity::onExit() {
  Activity::onExit();
  stopPortal();
}

bool CaptivePortalActivity::preventAutoSleep() { return state == STARTING || state == RUNNING; }

bool CaptivePortalActivity::skipLoopDelay() { return state == STARTING; }

void CaptivePortalActivity::loadTemplates() {
  templates.clear();
  templates.push_back(kBuiltinTemplate);

  auto directory = Storage.open(kPortalDirectory);
  if (!directory || !directory.isDirectory()) return;

  char name[97] = {};
  while (templates.size() < kMaxTemplates) {
    auto file = directory.openNextFile();
    if (!file) break;
    if (!file.isDirectory() && file.getName(name, sizeof(name)) > 0 && captive_portal::isSafeHtmlFilename(name) &&
        file.size() <= kMaxTemplateBytes) {
      templates.emplace_back(name);
    }
  }
}

void CaptivePortalActivity::promptForSsid() {
  auto keyboard = makeUniqueNoThrow<KeyboardEntryActivity>(renderer, mappedInput, tr(STR_CAPTIVE_PORTAL_ENTER_SSID),
                                                           apSsid, 32, InputType::Text);
  if (!keyboard) {
    LOG_ERR("PORTAL", "Could not allocate SSID keyboard");
    {
      RenderLock lock;
      state = ERROR;
    }
    requestUpdate();
    return;
  }

  startActivityForResult(std::move(keyboard), [this](const ActivityResult& result) {
    if (result.isCancelled) {
      RenderLock lock;
      state = SELECT_TEMPLATE;
      return;
    }

    const std::string& ssid = std::get<KeyboardResult>(result.data).text;
    RenderLock lock;
    if (!captive_portal::isValidSsid(ssid)) {
      state = SSID_ERROR;
      return;
    }
    apSsid = ssid;
    radioClaimed = true;
    state = STARTING;
  });
}

void CaptivePortalActivity::startPortal() {
  dnsServer = makeUniqueNoThrow<DNSServer>();
  if (!dnsServer) {
    LOG_ERR("PORTAL", "Could not allocate DNS server (%u bytes)", static_cast<unsigned>(sizeof(DNSServer)));
    stopPortal();
    {
      RenderLock lock;
      state = ERROR;
    }
    requestUpdate();
    return;
  }

  WiFi.mode(WIFI_AP);
  delay(100);
  wifiStarted = WiFi.softAP(apSsid.c_str(), nullptr, kApChannel, false, kMaxClients);
  if (!wifiStarted) {
    LOG_ERR("PORTAL", "Could not start access point");
    stopPortal();
    {
      RenderLock lock;
      state = ERROR;
    }
    requestUpdate();
    return;
  }

  delay(100);
  const IPAddress ip = WiFi.softAPIP();
  snprintf(apIp, sizeof(apIp), "%u.%u.%u.%u", static_cast<unsigned>(ip[0]), static_cast<unsigned>(ip[1]),
           static_cast<unsigned>(ip[2]), static_cast<unsigned>(ip[3]));
  if (!dnsServer->start(53, "*", WiFi.softAPIP())) {
    LOG_ERR("PORTAL", "Could not start DNS server");
    stopPortal();
    {
      RenderLock lock;
      state = ERROR;
    }
    requestUpdate();
    return;
  }

  httpd_config_t config = HTTPD_DEFAULT_CONFIG();
  config.stack_size = 8192;
  config.uri_match_fn = httpd_uri_match_wildcard;
  if (httpd_start(&webServer, &config) != ESP_OK) {
    LOG_ERR("PORTAL", "Could not start HTTP server");
    stopPortal();
    {
      RenderLock lock;
      state = ERROR;
    }
    requestUpdate();
    return;
  }
  httpd_uri_t get = {};
  get.uri = "/*";
  get.method = HTTP_GET;
  get.handler = serveGet;
  get.user_ctx = this;
  httpd_uri_t post = get;
  post.method = HTTP_POST;
  post.handler = servePost;
  if (httpd_register_uri_handler(webServer, &get) != ESP_OK || httpd_register_uri_handler(webServer, &post) != ESP_OK) {
    LOG_ERR("PORTAL", "Could not register HTTP routes");
    stopPortal();
    {
      RenderLock lock;
      state = ERROR;
    }
    requestUpdate();
    return;
  }

  {
    RenderLock lock;
    state = RUNNING;
  }
  lastStatusUpdateAt = millis();
  requestUpdate();
}

void CaptivePortalActivity::stopPortal() {
  if (webServer) {
    httpd_stop(webServer);
    webServer = nullptr;
  }
  if (dnsServer) {
    dnsServer->stop();
    dnsServer.reset();
  }
  if (wifiStarted) WiFi.softAPdisconnect(true);
  if (radioClaimed) {
    WiFi.mode(WIFI_OFF);
  }
  wifiStarted = false;
  radioClaimed = false;
}

esp_err_t CaptivePortalActivity::serveGet(httpd_req_t* request) {
  auto& activity = *static_cast<CaptivePortalActivity*>(request->user_ctx);
  const size_t queryLength = httpd_req_get_url_query_len(request);
  if (activity.selectedTemplate == kBuiltinTemplate || queryLength == 0 || strncmp(request->uri, "/get?", 5) != 0) {
    return activity.handleLandingPage(request);
  }
  if (queryLength > captive_portal::kMaxCustomBodyBytes) {
    return httpd_resp_send_err(request, HTTPD_400_BAD_REQUEST, tr(STR_CAPTIVE_PORTAL_CUSTOM_REJECTED));
  }
  std::string query(queryLength + 1, '\0');
  if (httpd_req_get_url_query_str(request, query.data(), query.size()) != ESP_OK) {
    return httpd_resp_send_err(request, HTTPD_400_BAD_REQUEST, tr(STR_CAPTIVE_PORTAL_CUSTOM_REJECTED));
  }
  query.resize(queryLength);
  std::vector<captive_portal::CustomField> fields;
  fields.reserve(captive_portal::kMaxCustomFields);
  if (!captive_portal::parseCustomForm(query, fields)) {
    return httpd_resp_send_err(request, HTTPD_400_BAD_REQUEST, tr(STR_CAPTIVE_PORTAL_CUSTOM_REJECTED));
  }
  return activity.handleCustomSubmission(request, fields);
}

esp_err_t CaptivePortalActivity::servePost(httpd_req_t* request) {
  auto& activity = *static_cast<CaptivePortalActivity*>(request->user_ctx);
  const bool custom = activity.selectedTemplate != kBuiltinTemplate;
  if (!custom && !(strncmp(request->uri, "/demo", 5) == 0 && (request->uri[5] == '\0' || request->uri[5] == '?'))) {
    httpd_resp_send_err(request, HTTPD_404_NOT_FOUND, tr(STR_CAPTIVE_PORTAL_PAGE_ERROR));
    return ESP_FAIL;
  }
  std::string body;
  const char* rejected = custom ? tr(STR_CAPTIVE_PORTAL_CUSTOM_REJECTED) : tr(STR_CAPTIVE_PORTAL_WEB_DEMO_REJECTED);
  if (!readFormBody(request, body, captive_portal::kMaxCustomBodyBytes, rejected)) return ESP_FAIL;
  std::vector<captive_portal::CustomField> fields;
  fields.reserve(captive_portal::kMaxCustomFields);
  if (!captive_portal::parseCustomForm(body, fields)) {
    return httpd_resp_send_err(request, HTTPD_400_BAD_REQUEST, rejected);
  }
  return custom ? activity.handleCustomSubmission(request, fields) : activity.handleDemoSubmission(request, fields);
}

bool CaptivePortalActivity::readFormBody(httpd_req_t* request, std::string& body, size_t maxBytes,
                                         const char* rejectedMessage) {
  char contentType[64] = {};
  if (httpd_req_get_hdr_value_str(request, "Content-Type", contentType, sizeof(contentType)) != ESP_OK ||
      strncmp(contentType, "application/x-www-form-urlencoded", 33) != 0 ||
      (contentType[33] != '\0' && contentType[33] != ';')) {
    httpd_resp_send_err(request, HTTPD_400_BAD_REQUEST, rejectedMessage);
    return false;
  }
  if (request->content_len > maxBytes) {
    httpd_resp_send_custom_err(request, "413 Payload Too Large", rejectedMessage);
    return false;
  }
  body.resize(request->content_len);
  size_t received = 0;
  while (received < body.size()) {
    const int count = httpd_req_recv(request, body.data() + received, std::min<size_t>(body.size() - received, 512));
    if (count <= 0) {
      httpd_resp_send_err(request, HTTPD_400_BAD_REQUEST, rejectedMessage);
      return false;
    }
    received += static_cast<size_t>(count);
  }
  return true;
}

esp_err_t CaptivePortalActivity::handleLandingPage(httpd_req_t* request) {
  if (selectedTemplate != kBuiltinTemplate) {
    return handleCustomPage(request);
  }

  const int length = snprintf(
      pageBuffer.data(), pageBuffer.size(),
      "<!doctype html><html><head><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
      "<title>%s</title></head><body><main><h1>%s</h1><p>%s</p><p>%s</p>"
      "<p><b>%s</b></p>"
      "<form method=\"post\" action=\"/demo\"><label>%s<input name=\"test_user\" maxlength=\"128\" required></label>"
      "<label>%s<input name=\"test_pass\" type=\"password\" maxlength=\"128\" required></label>"
      "<label><input type=\"checkbox\" name=\"demo_consent\" value=\"yes\" required>%s</label>"
      "<button type=\"submit\">%s</button></form></main></body></html>",
      tr(STR_CAPTIVE_PORTAL_WEB_TITLE), tr(STR_CAPTIVE_PORTAL_WEB_TITLE), tr(STR_CAPTIVE_PORTAL_WEB_DISCLOSURE),
      tr(STR_CAPTIVE_PORTAL_PRIVACY), tr(STR_CAPTIVE_PORTAL_WEB_DEMO_ONLY), tr(STR_CAPTIVE_PORTAL_WEB_DEMO_USER),
      tr(STR_CAPTIVE_PORTAL_WEB_DEMO_PASS), tr(STR_CAPTIVE_PORTAL_WEB_CONSENT_TEXT), tr(STR_CAPTIVE_PORTAL_WEB_SUBMIT));
  if (length < 0 || static_cast<size_t>(length) >= pageBuffer.size()) {
    return httpd_resp_send_err(request, HTTPD_500_INTERNAL_SERVER_ERROR, tr(STR_CAPTIVE_PORTAL_PAGE_ERROR));
  }
  httpd_resp_set_type(request, "text/html");
  return httpd_resp_send(request, pageBuffer.data(), length);
}

esp_err_t CaptivePortalActivity::handleCustomPage(httpd_req_t* request) {
  const std::string path = std::string(kPortalDirectory) + "/" + selectedTemplate;
  auto file = Storage.open(path.c_str());
  if (!file || file.isDirectory() || file.size() > kMaxTemplateBytes) {
    return httpd_resp_send_err(request, HTTPD_404_NOT_FOUND, tr(STR_CAPTIVE_PORTAL_PAGE_ERROR));
  }
  httpd_resp_set_type(request, "text/html");
  httpd_resp_set_hdr(request, "Cache-Control", "no-store");
  httpd_resp_set_hdr(request, "Content-Security-Policy",
                     "default-src 'none'; style-src 'unsafe-inline'; img-src data:; form-action 'self'");
  std::array<uint8_t, 192> chunk{};
  while (file.available()) {
    const int count = file.read(chunk.data(), chunk.size());
    if (count <= 0 || httpd_resp_send_chunk(request, reinterpret_cast<const char*>(chunk.data()), count) != ESP_OK) {
      return ESP_FAIL;
    }
  }
  return httpd_resp_send_chunk(request, nullptr, 0);
}

esp_err_t CaptivePortalActivity::handleDemoSubmission(httpd_req_t* request,
                                                      const std::vector<captive_portal::CustomField>& fields) {
  const auto valueFor = [&fields](std::string_view name) -> std::string_view {
    const auto field =
        std::find_if(fields.begin(), fields.end(), [name](const auto& item) { return item.first == name; });
    return field == fields.end() ? std::string_view{} : std::string_view(field->second);
  };
  const std::string_view username = valueFor("test_user");
  const std::string_view passphrase = valueFor("test_pass");
  const std::string_view consent = valueFor("demo_consent");
  if (!captive_portal::acceptsTestSubmission(consent, username, passphrase)) {
    return httpd_resp_send_err(request, HTTPD_400_BAD_REQUEST, tr(STR_CAPTIVE_PORTAL_WEB_DEMO_REJECTED));
  }
  if (!appendDemoSubmission(std::string(username), std::string(passphrase))) {
    return httpd_resp_send_err(request, HTTPD_500_INTERNAL_SERVER_ERROR, tr(STR_CAPTIVE_PORTAL_WEB_STORAGE_FAILED));
  }
  {
    RenderLock lock;
    ++submissionCount;
  }
  const int length = snprintf(pageBuffer.data(), pageBuffer.size(),
                              "<!doctype html><html><head><title>%s</title></head><body><h1>%s</h1><p>%s</p>"
                              "<p>%s</p></body></html>",
                              tr(STR_CAPTIVE_PORTAL_WEB_TITLE), tr(STR_CAPTIVE_PORTAL_WEB_THANKS),
                              tr(STR_CAPTIVE_PORTAL_WEB_DEMO_SAVED), tr(STR_CAPTIVE_PORTAL_LOG_PATH));
  if (length < 0 || static_cast<size_t>(length) >= pageBuffer.size()) {
    return httpd_resp_send_err(request, HTTPD_500_INTERNAL_SERVER_ERROR, tr(STR_CAPTIVE_PORTAL_PAGE_ERROR));
  }
  requestUpdate();
  httpd_resp_set_type(request, "text/html");
  return httpd_resp_send(request, pageBuffer.data(), length);
}

esp_err_t CaptivePortalActivity::handleCustomSubmission(httpd_req_t* request,
                                                        const std::vector<captive_portal::CustomField>& fields) {
  if (!appendCustomSubmission(fields)) {
    return httpd_resp_send_err(request, HTTPD_500_INTERNAL_SERVER_ERROR, tr(STR_CAPTIVE_PORTAL_WEB_STORAGE_FAILED));
  }
  {
    RenderLock lock;
    ++submissionCount;
  }
  const int length = snprintf(
      pageBuffer.data(), pageBuffer.size(),
      "<!doctype html><html><head><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
      "<meta name=\"color-scheme\" content=\"light\"><title>%s</title><style>"
      "*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;"
      "background:#f7f9fc;color:#20242c;font:16px/1.5 system-ui,Arial,sans-serif}"
      "main{width:min(100%%,420px);padding:32px 28px;background:#fff;border:1px solid #e2e7ef;"
      "border-radius:18px;box-shadow:0 12px 32px #1f2d3d14;text-align:center}"
      ".mark{width:52px;height:52px;display:grid;place-items:center;margin:0 auto 20px;"
      "border-radius:50%%;background:#eaf5ee;color:#18794e;font-size:28px}"
      "h1{font-size:26px;margin:0 0 8px}p{margin:0;color:#596579}"
      "</style></head><body><main><div class=\"mark\" aria-hidden=\"true\">&#10003;</div>"
      "<h1>%s</h1><p>%s</p></main></body></html>",
      tr(STR_CAPTIVE_PORTAL_WEB_THANKS), tr(STR_CAPTIVE_PORTAL_WEB_THANKS), tr(STR_CAPTIVE_PORTAL_CUSTOM_SAVED));
  if (length < 0 || static_cast<size_t>(length) >= pageBuffer.size()) {
    return httpd_resp_send_err(request, HTTPD_500_INTERNAL_SERVER_ERROR, tr(STR_CAPTIVE_PORTAL_PAGE_ERROR));
  }
  requestUpdate();
  httpd_resp_set_type(request, "text/html");
  httpd_resp_set_hdr(request, "Cache-Control", "no-store");
  return httpd_resp_send(request, pageBuffer.data(), length);
}

bool CaptivePortalActivity::appendDemoSubmission(const std::string& username, const std::string& passphrase) {
  const bool exists = Storage.exists(kDemoLogPath);
  auto file = Storage.open(kDemoLogPath, O_WRITE | O_CREAT | O_APPEND);
  if (!file) {
    LOG_ERR("PORTAL", "Could not open demo log");
    return false;
  }
  if (!exists && file.println(kDemoCsvHeader) != sizeof(kDemoCsvHeader) + 1) {
    LOG_ERR("PORTAL", "Could not write demo log header");
    return false;
  }
  const std::string line = std::to_string(millis()) + "," + recon::csvField(apSsid) + "," + recon::csvField(username) +
                           "," + recon::csvField(passphrase);
  if (file.print(line.c_str()) != line.size() || file.println() != 2) {
    LOG_ERR("PORTAL", "Could not write demo log");
    return false;
  }
  file.flush();
  const bool clean = file.getError() == 0;
  if (!file.close() || !clean) {
    LOG_ERR("PORTAL", "Could not finish demo log write");
    return false;
  }
  return true;
}

bool CaptivePortalActivity::appendCustomSubmission(const std::vector<captive_portal::CustomField>& fields) {
  const bool exists = Storage.exists(kCustomLogPath);
  auto file = Storage.open(kCustomLogPath, O_WRITE | O_CREAT | O_APPEND);
  if (!file) {
    LOG_ERR("PORTAL", "Could not open custom log");
    return false;
  }
  if (!exists && file.println(kCustomCsvHeader) != sizeof(kCustomCsvHeader) + 1) {
    LOG_ERR("PORTAL", "Could not write custom log header");
    return false;
  }

  char submissionId[17];
  snprintf(submissionId, sizeof(submissionId), "%08lx%08lx", static_cast<unsigned long>(esp_random()),
           static_cast<unsigned long>(esp_random()));
  const std::string prefix = std::string(submissionId) + ",";
  const std::string metadata =
      "," + std::to_string(millis()) + "," + recon::csvField(apSsid) + "," + recon::csvField(selectedTemplate) + ",";
  for (const auto& [name, value] : fields) {
    const std::string line = prefix + "field" + metadata + recon::csvField(name) + "," + recon::csvField(value);
    if (file.print(line.c_str()) != line.size() || file.println() != 2) {
      LOG_ERR("PORTAL", "Could not write custom log");
      return false;
    }
  }
  const std::string complete = prefix + "complete" + metadata + ",";
  if (file.print(complete.c_str()) != complete.size() || file.println() != 2) {
    LOG_ERR("PORTAL", "Could not finish custom log record");
    return false;
  }

  file.flush();
  const bool clean = file.getError() == 0;
  if (!file.close() || !clean) {
    LOG_ERR("PORTAL", "Could not finish custom log write");
    return false;
  }
  return true;
}

void CaptivePortalActivity::loop() {
  State currentState;
  {
    RenderLock lock;
    currentState = state;
  }

  if (currentState == RUNNING) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      stopPortal();
      {
        RenderLock lock;
        state = STOPPED;
        clientCount = 0;
      }
      requestUpdate();
      return;
    }
    const unsigned long now = millis();
    if (now - lastStatusUpdateAt >= kStatusRefreshMs) {
      lastStatusUpdateAt = now;
      const uint8_t clients = WiFi.softAPgetStationNum();
      bool changed;
      {
        RenderLock lock;
        changed = clientCount != clients;
        clientCount = clients;
      }
      if (changed) requestUpdate();
    }
    return;
  }

  if (currentState == STARTING) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      radioClaimed = false;
      {
        RenderLock lock;
        state = INTRO;
      }
      requestUpdate();
      return;
    }
    if (radioReleased()) startPortal();
    return;
  }

  if (currentState == INTRO) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
      {
        RenderLock lock;
        state = SELECT_TEMPLATE;
      }
      requestUpdate();
    } else if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      finish();
    }
    return;
  }

  if (currentState == SELECT_TEMPLATE) {
    const int count = static_cast<int>(templates.size());
    const bool swap = mappedInput.isNavDirectionSwapped();
    const auto scrollNext = swap ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
    const auto scrollPrev = swap ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
    const auto frontNext = swap ? MappedInputManager::Button::Left : MappedInputManager::Button::Right;
    const auto frontPrev = swap ? MappedInputManager::Button::Right : MappedInputManager::Button::Left;
    bool changed = false;
    if (count > 0 && (mappedInput.wasReleased(scrollNext) || mappedInput.wasReleased(frontNext))) {
      {
        RenderLock lock;
        selectorIndex = ButtonNavigator::nextIndex(selectorIndex, count);
      }
      changed = true;
    }
    if (count > 0 && (mappedInput.wasReleased(scrollPrev) || mappedInput.wasReleased(frontPrev))) {
      {
        RenderLock lock;
        selectorIndex = ButtonNavigator::previousIndex(selectorIndex, count);
      }
      changed = true;
    }
    if (mappedInput.wasReleased(MappedInputManager::Button::Confirm) && count > 0) {
      {
        RenderLock lock;
        selectedTemplate = templates[selectorIndex];
        state = ENTER_SSID;
      }
      promptForSsid();
    } else if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      {
        RenderLock lock;
        state = INTRO;
      }
      requestUpdate();
    } else if (changed) {
      requestUpdate();
    }
    return;
  }

  if (currentState == SSID_ERROR) {
    if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
      {
        RenderLock lock;
        state = SELECT_TEMPLATE;
      }
      requestUpdate();
    }
    return;
  }

  if (currentState == STOPPED && mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
    if (!Storage.ensureDirectoryExists("/recon") || !Storage.ensureDirectoryExists(kPortalDirectory)) {
      RenderLock lock;
      state = STORAGE_ERROR;
      requestUpdate();
      return;
    }
    loadTemplates();
    {
      RenderLock lock;
      selectorIndex = 0;
      listTop = 0;
      state = SELECT_TEMPLATE;
    }
    requestUpdate();
    return;
  }

  if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
}

void CaptivePortalActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int width = renderer.getScreenWidth();
  const int height = renderer.getScreenHeight();
  renderer.clearScreen();
  char templateCount[16] = {};
  if (state == SELECT_TEMPLATE)
    snprintf(templateCount, sizeof(templateCount), "%u", static_cast<unsigned>(templates.size()));
  const char* title = state == SELECT_TEMPLATE ? tr(STR_CAPTIVE_PORTAL_TEMPLATES) : tr(STR_CAPTIVE_PORTAL_TITLE);
  const char* subtitle =
      state == RUNNING ? selectedTemplate.c_str() : (state == SELECT_TEMPLATE ? templateCount : nullptr);
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, width, metrics.headerHeight}, title, subtitle);

  int y = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing * 2;
  const int left = metrics.contentSidePadding;
  if (state == INTRO) {
    renderer.drawText(UI_10_FONT_ID, left, y, tr(STR_CAPTIVE_PORTAL_WARNING_TITLE), true, EpdFontFamily::BOLD);
    y += renderer.getLineHeight(UI_10_FONT_ID) + metrics.verticalSpacing;
    renderer.drawText(UI_10_FONT_ID, left, y, tr(STR_CAPTIVE_PORTAL_WARNING_LINE_1));
    y += renderer.getLineHeight(UI_10_FONT_ID) + metrics.verticalSpacing;
    renderer.drawText(UI_10_FONT_ID, left, y, tr(STR_CAPTIVE_PORTAL_WARNING_LINE_2));
    y += renderer.getLineHeight(UI_10_FONT_ID) + metrics.verticalSpacing;
    renderer.drawText(UI_10_FONT_ID, left, y, tr(STR_CAPTIVE_PORTAL_INTRO), true, EpdFontFamily::BOLD);
    y += renderer.getLineHeight(UI_10_FONT_ID) + metrics.verticalSpacing;
    char ssidText[96];
    snprintf(ssidText, sizeof(ssidText), tr(STR_CAPTIVE_PORTAL_SSID_FORMAT), apSsid.c_str());
    renderer.drawText(UI_10_FONT_ID, left, y, ssidText);
    y += renderer.getLineHeight(UI_10_FONT_ID) + metrics.verticalSpacing;
    renderer.drawText(UI_10_FONT_ID, left, y, tr(STR_CAPTIVE_PORTAL_PRIVACY));
    y += renderer.getLineHeight(UI_10_FONT_ID) + metrics.verticalSpacing;
    renderer.drawText(UI_10_FONT_ID, left, y, tr(STR_CAPTIVE_PORTAL_DEMO_VALUES));
    y += renderer.getLineHeight(UI_10_FONT_ID) + metrics.verticalSpacing;
    renderer.drawText(UI_10_FONT_ID, left, y, tr(STR_CAPTIVE_PORTAL_TEMPLATE_PATH));
    const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_CAPTIVE_PORTAL_START), "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  } else if (state == SELECT_TEMPLATE) {
    const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
    const int contentHeight = height - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;
    recon::drawScrollList(
        renderer, contentTop, contentHeight, static_cast<int>(templates.size()), listTop, selectorIndex,
        [this](int i) { return templates[static_cast<size_t>(i)]; },
        [this](int i) {
          return templates[static_cast<size_t>(i)] == kBuiltinTemplate
                     ? std::string(tr(STR_CAPTIVE_PORTAL_BUILTIN_TEMPLATE))
                     : std::string(tr(STR_CAPTIVE_PORTAL_CUSTOM_TEMPLATE));
        });
    const auto labels = mappedInput.mapLabels(tr(STR_EXIT), tr(STR_SELECT), "^", "v");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  } else if (state == STARTING) {
    renderer.drawCenteredText(UI_10_FONT_ID, height / 2, tr(STR_CAPTIVE_PORTAL_STARTING));
    const auto labels = mappedInput.mapLabels(tr(STR_CANCEL), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  } else if (state == ENTER_SSID) {
    renderer.drawCenteredText(UI_10_FONT_ID, height / 2, tr(STR_CAPTIVE_PORTAL_ENTER_SSID));
  } else if (state == RUNNING || state == STOPPED) {
    renderer.drawText(UI_12_FONT_ID, left, y,
                      state == RUNNING ? tr(STR_CAPTIVE_PORTAL_ACTIVE) : tr(STR_CAPTIVE_PORTAL_STOPPED), true,
                      EpdFontFamily::BOLD);
    y += renderer.getLineHeight(UI_12_FONT_ID) + metrics.verticalSpacing;
    char ssidText[96];
    snprintf(ssidText, sizeof(ssidText), tr(STR_CAPTIVE_PORTAL_SSID_FORMAT), apSsid.c_str());
    renderer.drawText(UI_10_FONT_ID, left, y, ssidText);
    y += renderer.getLineHeight(UI_10_FONT_ID) + metrics.verticalSpacing;
    char url[48];
    snprintf(url, sizeof(url), tr(STR_CAPTIVE_PORTAL_URL_FORMAT), apIp);
    renderer.drawText(UI_10_FONT_ID, left, y, url);
    y += renderer.getLineHeight(UI_10_FONT_ID) + metrics.verticalSpacing;
    char status[64];
    snprintf(status, sizeof(status), tr(STR_CAPTIVE_PORTAL_STATUS_FORMAT), static_cast<unsigned int>(submissionCount),
             static_cast<unsigned int>(clientCount));
    renderer.drawText(UI_10_FONT_ID, left, y, status);
    y += renderer.getLineHeight(UI_10_FONT_ID) + metrics.verticalSpacing;
    renderer.drawText(UI_10_FONT_ID, left, y,
                      selectedTemplate == kBuiltinTemplate ? tr(STR_CAPTIVE_PORTAL_LOG_PATH)
                                                           : tr(STR_CAPTIVE_PORTAL_CUSTOM_LOG_PATH));
    const auto labels = state == RUNNING
                            ? mappedInput.mapLabels(tr(STR_CAPTIVE_PORTAL_STOP), "", "", "")
                            : mappedInput.mapLabels(tr(STR_EXIT), tr(STR_CAPTIVE_PORTAL_CONFIGURE_AGAIN), "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  } else if (state == SSID_ERROR) {
    renderer.drawCenteredText(UI_10_FONT_ID, height / 2, tr(STR_CAPTIVE_PORTAL_SSID_INVALID));
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  } else {
    renderer.drawCenteredText(
        UI_10_FONT_ID, height / 2,
        state == STORAGE_ERROR ? tr(STR_CAPTIVE_PORTAL_STORAGE_FAILED) : tr(STR_CAPTIVE_PORTAL_START_FAILED));
    const auto labels = mappedInput.mapLabels(tr(STR_EXIT), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  }

  renderer.displayBuffer();
}
