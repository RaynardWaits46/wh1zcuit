#include <gtest/gtest.h>

#include "activities/apps/recon/NetGuard.h"

namespace {
using namespace recon::netguard;
}  // namespace

TEST(NetGuard, WorstWinsAndSkipIsNeutral) {
  EXPECT_EQ(worst(Verdict::Pass, Verdict::Warn), Verdict::Warn);
  EXPECT_EQ(worst(Verdict::Fail, Verdict::Warn), Verdict::Fail);
  EXPECT_EQ(worst(Verdict::Skipped, Verdict::Pass), Verdict::Pass);
  EXPECT_EQ(worst(Verdict::Fail, Verdict::Skipped), Verdict::Fail);
  EXPECT_EQ(worst(Verdict::Skipped, Verdict::Skipped), Verdict::Skipped);
}

TEST(NetGuard, ParsesHttpStatusLine) {
  EXPECT_EQ(parseHttpStatus("HTTP/1.1 204 No Content"), 204);
  EXPECT_EQ(parseHttpStatus("HTTP/1.0 302 Found"), 302);
  EXPECT_EQ(parseHttpStatus("HTTP/1.1 20"), -1);
  EXPECT_EQ(parseHttpStatus("<html>"), -1);
  EXPECT_EQ(parseHttpStatus(nullptr), -1);
}

TEST(NetGuard, CaptivePortalVerdicts) {
  EXPECT_EQ(captiveFromGoogle(true, 204), Verdict::Pass);
  EXPECT_EQ(captiveFromGoogle(true, 302), Verdict::Warn);
  EXPECT_EQ(captiveFromGoogle(true, 200), Verdict::Warn);
  EXPECT_EQ(captiveFromGoogle(false, -1), Verdict::Fail);
  EXPECT_EQ(captiveFromApple(true, 200, true), Verdict::Pass);
  EXPECT_EQ(captiveFromApple(true, 200, false), Verdict::Warn);
  EXPECT_EQ(captiveFromApple(false, -1, false), Verdict::Fail);
}

TEST(NetGuard, InvalidProbeNameIsUnderInvalidTld) {
  EXPECT_EQ(invalidProbeName(0xdeadbeef), "ng-deadbeef.invalid");
  EXPECT_EQ(invalidProbeName(1), "ng-00000001.invalid");
  EXPECT_EQ(nxdomainVerdict(true), Verdict::Fail);
  EXPECT_EQ(nxdomainVerdict(false), Verdict::Pass);
}

TEST(NetGuard, KnownNameMatching) {
  EXPECT_TRUE(matchesKnown(kKnownNames[0], Ip4{1, 0, 0, 1}));
  EXPECT_FALSE(matchesKnown(kKnownNames[0], Ip4{192, 168, 1, 2}));
  EXPECT_TRUE(matchesKnown(kKnownNames[1], Ip4{8, 8, 4, 4}));
}

TEST(NetGuard, KnownNamesVerdict) {
  const Lookup allGood[] = {Lookup::Match, Lookup::Match};
  const Lookup spoofed[] = {Lookup::Match, Lookup::Mismatch};
  const Lookup partial[] = {Lookup::Match, Lookup::NoAnswer};
  const Lookup none[] = {Lookup::NoAnswer, Lookup::NoAnswer};
  EXPECT_EQ(knownNamesVerdict(allGood, 2), Verdict::Pass);
  EXPECT_EQ(knownNamesVerdict(spoofed, 2), Verdict::Fail);
  EXPECT_EQ(knownNamesVerdict(partial, 2), Verdict::Warn);
  EXPECT_EQ(knownNamesVerdict(none, 2), Verdict::Skipped);
}

TEST(NetGuard, TlsVerdict) {
  const TlsProbe clean[] = {{true, true}, {true, true}};
  const TlsProbe intercepted[] = {{true, false}, {true, false}};
  const TlsProbe oneOff[] = {{true, true}, {true, false}};
  const TlsProbe oneReachableFails[] = {{false, false}, {true, false}};
  const TlsProbe unreachable[] = {{false, false}, {false, false}};
  EXPECT_EQ(tlsVerdict(clean, 2, false, true), Verdict::Pass);
  EXPECT_EQ(tlsVerdict(intercepted, 2, false, true), Verdict::Fail);
  EXPECT_EQ(tlsVerdict(oneOff, 2, false, true), Verdict::Warn);
  EXPECT_EQ(tlsVerdict(oneReachableFails, 2, false, true), Verdict::Warn);
  EXPECT_EQ(tlsVerdict(unreachable, 2, false, true), Verdict::Skipped);
  EXPECT_EQ(tlsVerdict(intercepted, 2, true, true), Verdict::Skipped);    // captive
  EXPECT_EQ(tlsVerdict(intercepted, 2, false, false), Verdict::Skipped);  // no clock
}

TEST(NetGuard, IsolationAndSecurity) {
  EXPECT_EQ(isolationVerdict(0), Verdict::Pass);
  EXPECT_EQ(isolationVerdict(3), Verdict::Warn);
  EXPECT_EQ(securityVerdict(Security::Open), Verdict::Warn);
  EXPECT_EQ(securityVerdict(Security::Wep), Verdict::Fail);
  EXPECT_EQ(securityVerdict(Security::Wpa), Verdict::Pass);
}

TEST(NetGuard, TripwireAggregatesAndRateLimits) {
  TripwireTable<4> table;
  const uint32_t ip = packIp(192, 168, 1, 50);
  EXPECT_TRUE(table.record(ip, 22, 1000));   // first hit logs
  EXPECT_FALSE(table.record(ip, 22, 2000));  // inside interval
  EXPECT_TRUE(table.record(ip, 22, 11000));  // interval elapsed
  EXPECT_TRUE(table.record(ip, 23, 11000));  // new port is a new row
  EXPECT_EQ(table.size(), 2);
  EXPECT_EQ(table.totalHits(), 4u);
  ASSERT_NE(table.lookup(ip, 22), nullptr);
  EXPECT_EQ(table.lookup(ip, 22)->count, 3u);
}

TEST(NetGuard, TripwireFlushesHeldBackCountsOnce) {
  TripwireTable<4> table;
  const uint32_t ip = packIp(192, 168, 1, 50);
  table.record(ip, 22, 1000);  // logged at count 1
  table.record(ip, 22, 2000);  // held back by the rate limit
  table.record(ip, 23, 2000);  // logged at count 1
  int flushed = 0;
  table.takeUnlogged([&](const TripwireHit& hit) {
    flushed++;
    EXPECT_EQ(hit.port, 22);
    EXPECT_EQ(hit.count, 2u);
  });
  EXPECT_EQ(flushed, 1);
  table.takeUnlogged([&](const TripwireHit&) { flushed++; });
  EXPECT_EQ(flushed, 1);  // nothing left to write
}

TEST(NetGuard, TripwireEvictsStalestWhenFull) {
  TripwireTable<2> table;
  table.record(packIp(10, 0, 0, 1), 22, 100);
  table.record(packIp(10, 0, 0, 2), 22, 200);
  table.record(packIp(10, 0, 0, 1), 22, 300);  // refresh .1
  table.record(packIp(10, 0, 0, 3), 22, 400);  // evicts .2
  EXPECT_EQ(table.size(), 2);
  EXPECT_EQ(table.lookup(packIp(10, 0, 0, 2), 22), nullptr);
  EXPECT_NE(table.lookup(packIp(10, 0, 0, 3), 22), nullptr);
}

TEST(NetGuard, TripwireCsvRow) {
  TripwireHit hit;
  hit.ip = packIp(192, 168, 1, 7);
  hit.port = 445;
  hit.count = 2;
  EXPECT_EQ(tripwireCsvRow("2026-12-17T10:00:00Z", hit), "2026-12-17T10:00:00Z,192.168.1.7,445,2\n");
  EXPECT_EQ(ipString(packIp(10, 1, 2, 3)), "10.1.2.3");
}
