#pragma once

#include <esp_http_server.h>

#include <array>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "CaptivePortalLogic.h"
#include "activities/Activity.h"

class DNSServer;
class CaptivePortalActivity final : public Activity {
 public:
  explicit CaptivePortalActivity(GfxRenderer& renderer, MappedInputManager& mappedInput);
  ~CaptivePortalActivity() override;

  void onEnter() override;
  void onExit() override;
  void loop() override;
  void render(RenderLock&&) override;
  bool preventAutoSleep() override;
  bool skipLoopDelay() override;
  bool requiresExclusiveRadio() const override { return radioClaimed; }

 private:
  enum State { INTRO, SELECT_TEMPLATE, ENTER_SSID, STARTING, RUNNING, STOPPED, ERROR, STORAGE_ERROR, SSID_ERROR };

  State state = INTRO;
  std::unique_ptr<DNSServer> dnsServer;
  httpd_handle_t webServer = nullptr;
  std::vector<std::string> templates;
  std::string selectedTemplate;
  std::string apSsid;
  int selectorIndex = 0;
  int listTop = 0;
  bool wifiStarted = false;
  bool radioClaimed = false;
  uint32_t submissionCount = 0;
  uint8_t clientCount = 0;
  char apIp[16] = {};
  std::array<char, 1536> pageBuffer{};
  unsigned long lastStatusUpdateAt = 0;

  void loadTemplates();
  void promptForSsid();
  void startPortal();
  void stopPortal();
  bool radioReleased() const;
  static esp_err_t serveGet(httpd_req_t* request);
  static esp_err_t servePost(httpd_req_t* request);
  static bool readFormBody(httpd_req_t* request, std::string& body, size_t maxBytes, const char* rejectedMessage);
  esp_err_t handleLandingPage(httpd_req_t* request);
  esp_err_t handleCustomPage(httpd_req_t* request);
  esp_err_t handleDemoSubmission(httpd_req_t* request, const std::vector<captive_portal::CustomField>& fields);
  esp_err_t handleCustomSubmission(httpd_req_t* request, const std::vector<captive_portal::CustomField>& fields);
  bool appendDemoSubmission(const std::string& username, const std::string& passphrase);
  bool appendCustomSubmission(const std::vector<captive_portal::CustomField>& fields);
};
