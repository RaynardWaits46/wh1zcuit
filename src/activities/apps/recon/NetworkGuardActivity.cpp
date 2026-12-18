#include "NetworkGuardActivity.h"

#include <EpdFontFamily.h>
#include <HalStorage.h>
#include <I18n.h>
#include <SecureClient.h>
#include <TrustedTime.h>
#include <WiFi.h>
#include <WiFiClient.h>
#include <esp_random.h>
#include <esp_wifi.h>
#include <lwip/sockets.h>
#include <lwip/tcp.h>
#include <lwip/tcpip.h>

#include <cerrno>
#include <cstdio>
#include <ctime>
#include <string>
#include <utility>

#include "HostScan.h"
#include "MappedInputManager.h"
#include "NetGuardRoots.h"
#include "ReconListView.h"
#include "activities/RenderLock.h"
#include "activities/network/WifiSelectionActivity.h"
#include "components/UITheme.h"
#include "fontIds.h"
#include "network/HttpDownloader.h"
#include "util/ButtonNavigator.h"

using recon::netguard::Verdict;

namespace {
constexpr unsigned long kSaveHoldMs = 500;
constexpr int32_t kHttpTimeoutMs = 4000;
constexpr int32_t kTcpProbeTimeoutMs = 3000;
constexpr uint32_t kTlsTimeoutMs = 10000;
// SNTP waits a random 0-5 s before its first request, so allow for that plus the
// round trip. A sync the WiFi picker already finished within the update interval
// counts, which is the usual case.
constexpr uint32_t kClockSyncMs = 12000;
constexpr uint32_t kRecentSyncMs = 3UL * 60 * 60 * 1000;
constexpr unsigned long kBannerMs = 4000;
// Sweep sockets per batch. lwIP has 16 sockets in total; leave room for the rest.
constexpr int kSweepBatch = 8;
constexpr int kSweepWaitMs = 300;
constexpr uint16_t kSweepPort = 80;

// Each probe host is run by the CA it chains to, so its chain stays stable.
constexpr const char* kTlsHosts[] = {"www.google.com", "valid.x1.test-certs.letsencrypt.org"};
constexpr int kTlsHostCount = 2;

std::string ipStr(const IPAddress& ip) { return recon::hostscan::ipToString(ip[0], ip[1], ip[2], ip[3]); }

// Wall-clock stamp when the clock is trusted, else seconds since boot so rows
// still order correctly.
std::string timeStamp() {
  const int64_t now = trustedtime::trustedNow();
  char buf[32];
  if (now == 0) {
    snprintf(buf, sizeof(buf), "uptime+%lus", millis() / 1000);
    return buf;
  }
  const time_t t = static_cast<time_t>(now);
  tm parts{};
  gmtime_r(&t, &parts);
  strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &parts);
  return buf;
}

// File names use local time (the reader's timezone setting) so they match the
// clock on the wall; log contents stay UTC. Seconds keep two runs started in the
// same minute from overwriting each other.
std::string fileStamp() {
  const int64_t now = trustedtime::trustedNow();
  char buf[24];
  if (now == 0) {
    snprintf(buf, sizeof(buf), "uptime%lu", millis() / 1000);
    return buf;
  }
  const time_t t = static_cast<time_t>(now);
  tm parts{};
  localtime_r(&t, &parts);
  strftime(buf, sizeof(buf), "%Y-%m-%d_%H%M%S", &parts);
  return buf;
}

// Sends a bare GET and returns the status code, or -1. With wantBody,
// bodyHasSuccess reports whether the body opens with "Success" (Apple's probe).
int httpProbe(const char* host, const char* path, bool wantBody, bool& reached, bool& bodyHasSuccess) {
  reached = false;
  bodyHasSuccess = false;
  WiFiClient client;
  if (!client.connect(host, 80, kHttpTimeoutMs)) return -1;
  reached = true;
  client.printf("GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n", path, host);
  client.setTimeout(kHttpTimeoutMs);
  const String firstLine = client.readStringUntil('\n');
  const int status = recon::netguard::parseHttpStatus(firstLine.c_str());
  // Only Apple's probe needs the body, and its success marker sits near the top.
  // Skipping it for Google avoids waiting out the read timeout on an empty 204.
  if (wantBody) {
    char body[512];
    const size_t n = client.readBytes(body, sizeof(body) - 1);
    body[n] = '\0';
    bodyHasSuccess = strstr(body, "Success") != nullptr;
  }
  client.stop();
  return status;
}

bool tcpReachable(const char* host, uint16_t port) {
  WiFiClient client;
  const bool ok = client.connect(host, port, kTcpProbeTimeoutMs);
  client.stop();
  return ok;
}
}  // namespace

// ---- lifecycle ----

void NetworkGuardActivity::onEnter() {
  Activity::onEnter();
  state = CHECKING_WIFI;
  menuIndex = 0;
  requestUpdate();

  // Same on-demand connection as the other network tiles: reuse a live link,
  // otherwise bring one up through the normal picker.
  if (WiFi.status() == WL_CONNECTED) {
    state = MENU;
    requestUpdate();
    return;
  }
  startActivityForResult(std::make_unique<WifiSelectionActivity>(renderer, mappedInput),
                         [this](const ActivityResult& result) {
                           if (!result.isCancelled && WiFi.status() == WL_CONNECTED) {
                             state = MENU;
                           } else {
                             finish();
                           }
                         });
}

void NetworkGuardActivity::onExit() {
  Activity::onExit();
  stopTripwire();
  results.clear();
  powerSaveGuard.reset();
  // This tile owns the connection it brought up. onExit runs under the render lock.
  if (WiFi.getMode() != WIFI_MODE_NULL) WiFi.disconnect(false);
}

void NetworkGuardActivity::addResult(const char* name, Verdict verdict, std::string detail) {
  RenderLock lock;
  results.push_back(Result{name, verdict, std::move(detail)});
  overall = recon::netguard::worst(overall, verdict);
}

// Render reads the status line on the display task, so writes take the lock.
void NetworkGuardActivity::setStatus(std::string text) {
  RenderLock lock;
  statusLine = std::move(text);
}

// ---- check ----

void NetworkGuardActivity::startCheck() {
  powerSaveGuard.emplace();
  {
    RenderLock lock;
    results.clear();
  }
  overall = Verdict::Skipped;
  captive = false;
  clockTrusted = false;
  sweepIndex = 0;
  sweepTotal = 0;
  peersAnswered = 0;
  selectorIndex = 0;
  listTop = 0;
  step = STEP_FACTS;
  setStatus("Reading network");
  state = CHECK_RUNNING;
  requestUpdate();
}

// One step per loop pass so the screen can show progress between slow probes.
void NetworkGuardActivity::runStep() {
  if (WiFi.status() != WL_CONNECTED) {
    addResult("WiFi", Verdict::Fail, "Connection dropped during check");
    step = STEP_DONE;
  }
  switch (step) {
    case STEP_FACTS:
      checkFacts();
      step = STEP_CAPTIVE;
      setStatus("Captive portal");
      break;
    case STEP_CAPTIVE:
      checkCaptive();
      step = STEP_NXDOMAIN;
      setStatus("DNS rewriting");
      break;
    case STEP_NXDOMAIN:
      checkNxdomain();
      step = STEP_KNOWN_NAMES;
      setStatus("DNS spoofing");
      break;
    case STEP_KNOWN_NAMES:
      checkKnownNames();
      step = STEP_CLOCK;
      setStatus("Syncing clock");
      break;
    case STEP_CLOCK:
      checkClock();
      step = STEP_TLS;
      setStatus("TLS interception");
      break;
    case STEP_TLS:
      checkTls();
      step = STEP_ISOLATION;
      setStatus("Peer sweep");
      break;
    case STEP_ISOLATION:
      sweepBatch();
      if (sweepIndex >= sweepTotal) {
        char detail[48];
        snprintf(detail, sizeof(detail), "%d of %d addresses answered", peersAnswered, sweepTotal);
        addResult("Client isolation", recon::netguard::isolationVerdict(peersAnswered),
                  peersAnswered > 0 ? std::string("Other devices reachable: ") + detail : detail);
        step = STEP_DONE;
      }
      break;
    case STEP_DONE:
      break;
  }
  if (step == STEP_DONE) {
    powerSaveGuard.reset();
    setStatus("Hold OK to save the report");
    state = CHECK_RESULTS;
  }
  requestUpdate();
}

void NetworkGuardActivity::checkFacts() {
  wifi_ap_record_t ap{};
  auto security = recon::netguard::Security::Unknown;
  if (esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
    if (ap.authmode == WIFI_AUTH_OPEN) {
      security = recon::netguard::Security::Open;
    } else if (ap.authmode == WIFI_AUTH_WEP) {
      security = recon::netguard::Security::Wep;
    } else {
      // WPA, WPA2, WPA3, enterprise and OWE all encrypt the air link.
      security = recon::netguard::Security::Wpa;
    }
  }
  const char* label = security == recon::netguard::Security::Open  ? "Open, no encryption"
                      : security == recon::netguard::Security::Wep ? "WEP, broken encryption"
                      : security == recon::netguard::Security::Wpa ? "Encrypted (WPA family)"
                                                                   : "Unknown";
  addResult("Security", recon::netguard::securityVerdict(security), label);

  std::string facts = std::string(WiFi.SSID().c_str()) + "  me " + ipStr(WiFi.localIP());
  addResult("Network", Verdict::Skipped, facts);
  addResult("Gateway / DNS", Verdict::Skipped, ipStr(WiFi.gatewayIP()) + " / " + ipStr(WiFi.dnsIP(0)));
}

void NetworkGuardActivity::checkCaptive() {
  bool reached = false;
  bool success = false;
  int status = httpProbe("connectivitycheck.gstatic.com", "/generate_204", false, reached, success);
  Verdict verdict = recon::netguard::captiveFromGoogle(reached, status);
  if (!reached) {
    // Some networks block Google but not Apple; try the second probe before giving up.
    status = httpProbe("captive.apple.com", "/hotspot-detect.html", true, reached, success);
    verdict = recon::netguard::captiveFromApple(reached, status, success);
  }
  captive = verdict == Verdict::Warn;
  std::string detail;
  if (!reached) {
    detail = "No internet: probes could not connect";
  } else if (captive) {
    detail = "Login page or rewrite (HTTP " + std::to_string(status) + ")";
  } else {
    detail = "Probe answered untouched";
  }
  addResult("Captive portal", verdict, detail);
}

void NetworkGuardActivity::checkNxdomain() {
  const std::string name = recon::netguard::invalidProbeName(esp_random());
  IPAddress got;
  const bool resolved = WiFi.hostByName(name.c_str(), got) == 1 && got != IPAddress(0, 0, 0, 0);
  addResult("DNS rewriting", recon::netguard::nxdomainVerdict(resolved),
            resolved ? "Fake name resolved to " + ipStr(got) : "Fake name correctly does not exist");
}

void NetworkGuardActivity::checkKnownNames() {
  recon::netguard::Lookup lookups[recon::netguard::kKnownNameCount];
  std::string detail;
  for (int i = 0; i < recon::netguard::kKnownNameCount; i++) {
    const auto& known = recon::netguard::kKnownNames[i];
    IPAddress got;
    if (WiFi.hostByName(known.host, got) != 1 || got == IPAddress(0, 0, 0, 0)) {
      lookups[i] = recon::netguard::Lookup::NoAnswer;
      continue;
    }
    const recon::netguard::Ip4 ip{got[0], got[1], got[2], got[3]};
    if (recon::netguard::matchesKnown(known, ip)) {
      lookups[i] = recon::netguard::Lookup::Match;
    } else {
      lookups[i] = recon::netguard::Lookup::Mismatch;
      if (!detail.empty()) detail += ", ";
      detail += std::string(known.host) + " -> " + ipStr(got);
    }
  }
  const Verdict verdict = recon::netguard::knownNamesVerdict(lookups, recon::netguard::kKnownNameCount);
  if (detail.empty()) {
    detail = verdict == Verdict::Pass ? "Known names resolve correctly" : "Some lookups got no answer";
  }
  addResult("DNS spoofing", verdict, detail);
}

// Certificate dates only mean something against a real clock. A stale clock
// would reject fresh certificates and look like interception, so sync first and
// skip the TLS test if that fails.
void NetworkGuardActivity::checkClock() {
  if (captive) return;
  clockTrusted = trustedtime::syncedWithin(kRecentSyncMs) || trustedtime::syncNow(kClockSyncMs);
}

void NetworkGuardActivity::checkTls() {
  recon::netguard::TlsProbe probes[kTlsHostCount] = {};
  std::string failedHosts;
  // Same floor the downloaders use: a handshake below it fails for lack of heap,
  // which would read as interception.
  const bool lowMemory = ESP.getFreeHeap() < HttpDownloader::MIN_TLS_FREE_HEAP ||
                         ESP.getMaxAllocHeap() < HttpDownloader::MIN_TLS_MAX_ALLOC;
  if (!captive && clockTrusted && !lowMemory) {
    for (int i = 0; i < kTlsHostCount; i++) {
      probes[i].tcpOk = tcpReachable(kTlsHosts[i], 443);
      if (!probes[i].tcpOk) continue;
      freeink::SecureClient client;
      client.setCACert(recon::netguard::kTrustRoots);
      client.setTimeout(kTlsTimeoutMs);
      probes[i].tlsOk = client.connect(kTlsHosts[i], 443) == 1;
      client.stop();
      if (!probes[i].tlsOk) {
        if (!failedHosts.empty()) failedHosts += ", ";
        failedHosts += kTlsHosts[i];
      }
    }
  }
  const Verdict verdict =
      lowMemory ? Verdict::Skipped : recon::netguard::tlsVerdict(probes, kTlsHostCount, captive, clockTrusted);
  std::string detail;
  if (lowMemory) {
    detail = "Skipped: low memory";
  } else if (captive) {
    detail = "Skipped behind captive portal";
  } else if (!clockTrusted) {
    detail = "Skipped: clock could not sync";
  } else if (verdict == Verdict::Skipped) {
    detail = "Skipped: port 443 unreachable";
  } else if (verdict == Verdict::Pass) {
    detail = "Certificates verify end to end";
  } else {
    detail = "Untrusted certificate from " + failedHosts;
  }
  addResult("TLS interception", verdict, detail);
}

// Non-blocking connects to a batch of neighbours. A connect that completes or is
// actively refused both prove a live host on the other end; silence proves nothing.
void NetworkGuardActivity::sweepBatch() {
  const IPAddress local = WiFi.localIP();
  const IPAddress mask = WiFi.subnetMask();
  const IPAddress gateway = WiFi.gatewayIP();
  if (sweepTotal == 0) {
    // Larger subnets sweep only our own /24 to keep the check short.
    sweepTotal = recon::hostscan::hostCountForLastOctetMask(mask[3]);
    if (sweepTotal == 0) return;
  }

  int fds[kSweepBatch];
  int opened = 0;
  while (opened < kSweepBatch && sweepIndex < sweepTotal) {
    sweepIndex++;
    const uint8_t last = recon::hostscan::hostLastOctet(local[3], mask[3], sweepIndex);
    const IPAddress target(local[0], local[1], local[2], last);
    if (target == local || target == gateway) continue;
    const int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (fd < 0) break;
    fcntl(fd, F_SETFL, fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(kSweepPort);
    addr.sin_addr.s_addr = static_cast<uint32_t>(target);
    if (connect(fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
      peersAnswered++;
      close(fd);
      continue;
    }
    if (errno != EINPROGRESS) {
      if (errno == ECONNREFUSED) peersAnswered++;
      close(fd);
      continue;
    }
    fds[opened++] = fd;
  }
  if (opened == 0) return;

  fd_set writable;
  FD_ZERO(&writable);
  int maxFd = -1;
  for (int i = 0; i < opened; i++) {
    FD_SET(fds[i], &writable);
    if (fds[i] > maxFd) maxFd = fds[i];
  }
  timeval wait{0, kSweepWaitMs * 1000};
  select(maxFd + 1, nullptr, &writable, nullptr, &wait);
  for (int i = 0; i < opened; i++) {
    if (FD_ISSET(fds[i], &writable)) {
      int err = 0;
      socklen_t len = sizeof(err);
      getsockopt(fds[i], SOL_SOCKET, SO_ERROR, &err, &len);
      if (err == 0 || err == ECONNREFUSED) peersAnswered++;
    }
    close(fds[i]);
  }
}

void NetworkGuardActivity::saveReport() {
  Storage.mkdir("/recon", true);
  const std::string path = "/recon/netcheck_" + fileStamp() + ".txt";
  String report = "Network Guard check\n";
  report += ("time: " + timeStamp() + "\n").c_str();
  report += "overall: ";
  report += recon::netguard::verdictLabel(overall);
  report += "\n\n";
  for (const auto& result : results) {
    report += result.name;
    report += ": ";
    report += result.verdict == Verdict::Skipped ? "-" : recon::netguard::verdictLabel(result.verdict);
    report += "  ";
    report += result.detail.c_str();
    report += "\n";
  }
  const bool saved = Storage.writeFile(path.c_str(), report);
  RenderLock lock;
  bannerMsg = saved ? "Saved to /recon" : "Save failed";
  bannerUntil = millis() + kBannerMs;
}

// ---- tripwire ----

// Tripwire listens through lwIP's raw TCP API rather than BSD sockets. A
// connect scan (nmap without root) completes the handshake and resets at once;
// by the time accept() runs the peer is gone and lwIP reports ENOTCONN with no
// source address. The raw accept callback fires the moment the handshake
// completes, in the TCP/IP task, so it still sees who connected.
namespace {
err_t onTripwireAccept(void* arg, tcp_pcb* newpcb, err_t err) {
  if (err != ERR_OK || newpcb == nullptr) return ERR_VAL;
  auto* queue = static_cast<NetworkGuardActivity::HitQueue*>(arg);
  uint32_t ip = 0;
  if (IP_IS_V4_VAL(newpcb->remote_ip)) ip = lwip_ntohl(ip4_addr_get_u32(ip_2_ip4(&newpcb->remote_ip)));
  queue->push(ip, newpcb->local_port);
  // Reset and free the connection without reading a byte. Returning ERR_ABRT
  // tells lwIP the pcb is already gone.
  tcp_abort(newpcb);
  return ERR_ABRT;
}
}  // namespace

void NetworkGuardActivity::HitQueue::push(uint32_t ip, uint16_t port) {
  portENTER_CRITICAL(&lock);
  if (count < kSize) {
    items[(head + count) % kSize] = Hit{ip, port};
    count++;
  }
  portEXIT_CRITICAL(&lock);
}

bool NetworkGuardActivity::HitQueue::pop(Hit& out) {
  portENTER_CRITICAL(&lock);
  const bool any = count > 0;
  if (any) {
    out = items[head];
    head = (head + 1) % kSize;
    count--;
  }
  portEXIT_CRITICAL(&lock);
  return any;
}

void NetworkGuardActivity::startTripwire() {
  stopTripwire();
  {
    RenderLock lock;
    tripwire = recon::netguard::TripwireTable<kTripwireCapacity>();
  }
  tripwireWriteFailed = false;
  listeningOn.clear();
  selectorIndex = 0;
  listTop = 0;

  LOCK_TCPIP_CORE();
  for (int i = 0; i < recon::netguard::kTripwirePortCount; i++) {
    tcp_pcb* pcb = tcp_new_ip_type(IPADDR_TYPE_V4);
    if (pcb == nullptr) continue;
    if (tcp_bind(pcb, IP_ADDR_ANY, recon::netguard::kTripwirePorts[i]) != ERR_OK) {
      tcp_close(pcb);
      continue;
    }
    // On success lwIP frees the original pcb and hands back a smaller listen pcb.
    tcp_pcb* listener = tcp_listen_with_backlog(pcb, 2);
    if (listener == nullptr) {
      tcp_close(pcb);
      continue;
    }
    tcp_arg(listener, &hitQueue);
    tcp_accept(listener, onTripwireAccept);
    listenPcbs[i] = listener;
    if (!listeningOn.empty()) listeningOn += ' ';
    listeningOn += std::to_string(recon::netguard::kTripwirePorts[i]);
  }
  UNLOCK_TCPIP_CORE();

  Storage.mkdir("/recon", true);
  const std::string path = "/recon/tripwire_" + fileStamp() + ".csv";
  tripwireLog = Storage.open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC);
  tripwireLogOpen = static_cast<bool>(tripwireLog);
  if (tripwireLogOpen) {
    const std::string header = recon::netguard::kTripwireCsvHeader;
    tripwireWriteFailed = tripwireLog.write(header.data(), header.size()) != header.size();
  } else {
    tripwireWriteFailed = true;
  }
  setStatus(tripwireWriteFailed ? "Logging off: SD write failed" : path);
  state = TRIPWIRE;
  requestUpdate();
}

// Drain what the accept callback queued: aggregate, then log rate-limited rows.
void NetworkGuardActivity::pollTripwire() {
  bool changed = false;
  HitQueue::Hit hit;
  while (hitQueue.pop(hit)) {
    bool shouldLog;
    {
      RenderLock lock;
      shouldLog = tripwire.record(hit.ip, hit.port, millis());
    }
    changed = true;
    if (shouldLog && tripwireLogOpen && !tripwireWriteFailed) {
      const auto* row = tripwire.lookup(hit.ip, hit.port);
      const std::string line = recon::netguard::tripwireCsvRow(timeStamp(), *row);
      // Stop logging at the first failed write rather than retrying every hit.
      if (tripwireLog.write(line.data(), line.size()) != line.size()) {
        tripwireWriteFailed = true;
        setStatus("Logging off: SD write failed");
      } else {
        tripwireLog.flush();
      }
    }
  }
  if (changed) requestUpdate();
}

void NetworkGuardActivity::stopTripwire() {
  bool armed = false;
  for (const auto* listener : listenPcbs) armed = armed || listener != nullptr;
  // Only take the TCP/IP lock when there is something to close: onExit also
  // runs when the WiFi picker was cancelled and the stack may never have started.
  if (armed) LOCK_TCPIP_CORE();
  for (auto*& listener : listenPcbs) {
    if (listener == nullptr) continue;
    // Clear the callback first so nothing fires into a dead queue.
    tcp_accept(listener, nullptr);
    tcp_arg(listener, nullptr);
    tcp_close(listener);
    listener = nullptr;
  }
  if (armed) UNLOCK_TCPIP_CORE();
  HitQueue::Hit discard;
  while (hitQueue.pop(discard)) {
  }
  if (tripwireLogOpen) {
    // Closing rows for counts the rate limit held back. takeUnlogged only touches
    // a field render never reads, so this is safe from onExit, which already
    // holds the render lock.
    if (!tripwireWriteFailed) {
      const std::string stamp = timeStamp();
      tripwire.takeUnlogged([&](const recon::netguard::TripwireHit& hit) {
        const std::string line = recon::netguard::tripwireCsvRow(stamp, hit);
        if (!tripwireWriteFailed && tripwireLog.write(line.data(), line.size()) != line.size()) {
          tripwireWriteFailed = true;
        }
      });
    }
    tripwireLog.close();
    tripwireLogOpen = false;
  }
}

// ---- input ----

// Side keys scroll; the bottom Left/Right keys have no other job on these
// screens, so they scroll too. Swap-aware, and never ButtonNavigator's
// auto-repeat, which would jump several rows per press.
void NetworkGuardActivity::handleListInput(int count, int& index) {
  const bool swap = mappedInput.isNavDirectionSwapped();
  const auto scrollNext = swap ? MappedInputManager::Button::Up : MappedInputManager::Button::Down;
  const auto scrollPrev = swap ? MappedInputManager::Button::Down : MappedInputManager::Button::Up;
  const auto scrollNextAlt = swap ? MappedInputManager::Button::Left : MappedInputManager::Button::Right;
  const auto scrollPrevAlt = swap ? MappedInputManager::Button::Right : MappedInputManager::Button::Left;
  if (count > 0 && (mappedInput.wasReleased(scrollNext) || mappedInput.wasReleased(scrollNextAlt))) {
    index = ButtonNavigator::nextIndex(index, count);
    requestUpdate();
  }
  if (count > 0 && (mappedInput.wasReleased(scrollPrev) || mappedInput.wasReleased(scrollPrevAlt))) {
    index = ButtonNavigator::previousIndex(index, count);
    requestUpdate();
  }
}

void NetworkGuardActivity::loop() {
  switch (state) {
    case CHECKING_WIFI:
      // Waiting on the WiFi picker; its result callback moves us on.
      return;

    case MENU: {
      handleListInput(2, menuIndex);
      if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
        if (menuIndex == 0) {
          startCheck();
        } else {
          startTripwire();
        }
      }
      if (mappedInput.wasReleased(MappedInputManager::Button::Back)) finish();
      return;
    }

    case CHECK_RUNNING:
      runStep();
      if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
        powerSaveGuard.reset();
        setStatus("Stopped early");
        state = CHECK_RESULTS;
        requestUpdate();
      }
      return;

    case CHECK_RESULTS:
      // The save banner times out on its own; redraw once to clear it.
      if (!bannerMsg.empty() && static_cast<long>(millis() - bannerUntil) >= 0) {
        {
          RenderLock lock;
          bannerMsg.clear();
        }
        requestUpdate();
      }
      handleListInput(static_cast<int>(results.size()), selectorIndex);
      if (mappedInput.wasReleased(MappedInputManager::Button::Confirm)) {
        if (mappedInput.getHeldTime() >= kSaveHoldMs) {
          saveReport();
          requestUpdate();
        } else {
          startCheck();
        }
      }
      if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
        setStatus("");
        state = MENU;
        requestUpdate();
      }
      return;

    case TRIPWIRE:
      pollTripwire();
      handleListInput(tripwire.size(), selectorIndex);
      if (mappedInput.wasReleased(MappedInputManager::Button::Back)) {
        stopTripwire();
        setStatus("");
        state = MENU;
        requestUpdate();
      }
      return;
  }
}

// ---- render ----

void NetworkGuardActivity::render(RenderLock&&) {
  const auto& metrics = UITheme::getInstance().getMetrics();
  const int pageWidth = renderer.getScreenWidth();
  const int pageHeight = renderer.getScreenHeight();
  const int pad = metrics.contentSidePadding;
  const int contentTop = metrics.topPadding + metrics.headerHeight + metrics.verticalSpacing;
  const int contentHeight = pageHeight - contentTop - metrics.buttonHintsHeight - metrics.verticalSpacing;

  renderer.clearScreen();
  const bool showBanner = state == CHECK_RESULTS && !bannerMsg.empty();
  GUI.drawHeader(renderer, Rect{0, metrics.topPadding, pageWidth, metrics.headerHeight}, tr(STR_NETWORK_GUARD),
                 showBanner ? bannerMsg.c_str() : nullptr);

  if (state == CHECKING_WIFI) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2, "Connecting...");
    renderer.displayBuffer();
    return;
  }

  if (state == MENU) {
    static const char* const kTitles[] = {"Check this network", "Tripwire"};
    static const char* const kSubtitles[] = {"Is this network lying to me?", "Log anyone probing this reader"};
    recon::drawScrollList(
        renderer, contentTop, contentHeight, 2, listTop, menuIndex, [](int i) { return std::string(kTitles[i]); },
        [](int i) { return std::string(kSubtitles[i]); });
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), tr(STR_SELECT), "^", "v");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == CHECK_RUNNING) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2 - 20, statusLine.c_str(), true, EpdFontFamily::BOLD);
    if (step == STEP_ISOLATION && sweepTotal > 0) {
      char progress[32];
      snprintf(progress, sizeof(progress), "%d/%d", sweepIndex, sweepTotal);
      renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2 + 20, progress);
    }
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "", "", "");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  if (state == CHECK_RESULTS) {
    const std::string headline = std::string("Overall: ") + recon::netguard::verdictLabel(overall);
    renderer.drawText(UI_10_FONT_ID, pad, contentTop, headline.c_str(), true, EpdFontFamily::BOLD);
    const int lineH = renderer.getLineHeight(UI_10_FONT_ID) + 6;
    if (!statusLine.empty()) {
      renderer.drawText(SMALL_FONT_ID, pad, contentTop + lineH, statusLine.c_str());
    }
    const int listY = contentTop + lineH * 2;
    recon::drawScrollList(
        renderer, listY, contentHeight - lineH * 2, static_cast<int>(results.size()), listTop, selectorIndex,
        [this](int i) {
          const Result& r = results[i];
          if (r.verdict == Verdict::Skipped) return std::string(r.name);
          return std::string(r.name) + ": " + recon::netguard::verdictLabel(r.verdict);
        },
        [this](int i) { return results[i].detail; });
    const auto labels = mappedInput.mapLabels(tr(STR_BACK), "Rerun", "^", "v");
    GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
    renderer.displayBuffer();
    return;
  }

  // TRIPWIRE
  const int lineH = renderer.getLineHeight(SMALL_FONT_ID) + 6;
  const std::string listening =
      listeningOn.empty() ? std::string("No ports could listen") : "Listening on " + listeningOn;
  renderer.drawText(UI_10_FONT_ID, pad, contentTop, listening.c_str(), true, EpdFontFamily::BOLD);
  const std::string me = "Me " + ipStr(WiFi.localIP()) + "  hits " + std::to_string(tripwire.totalHits());
  renderer.drawText(SMALL_FONT_ID, pad, contentTop + lineH + 4, me.c_str());
  renderer.drawText(SMALL_FONT_ID, pad, contentTop + lineH * 2 + 4, statusLine.c_str());
  const int listY = contentTop + lineH * 3 + 8;
  if (tripwire.size() == 0) {
    renderer.drawCenteredText(UI_10_FONT_ID, pageHeight / 2 + 30, "Waiting for connections");
  } else {
    recon::drawScrollList(
        renderer, listY, contentHeight - (listY - contentTop), tripwire.size(), listTop, selectorIndex,
        [this](int i) { return recon::netguard::ipString(tripwire.at(i).ip); },
        [this](int i) {
          const auto& hit = tripwire.at(i);
          return "port " + std::to_string(hit.port) + ", " + std::to_string(hit.count) + " hits";
        });
  }
  const auto labels = mappedInput.mapLabels("Stop", "", tripwire.size() > 0 ? "^" : "", tripwire.size() > 0 ? "v" : "");
  GUI.drawButtonHints(renderer, labels.btn1, labels.btn2, labels.btn3, labels.btn4);
  renderer.displayBuffer();
}
