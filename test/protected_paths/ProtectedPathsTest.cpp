#include <gtest/gtest.h>

#include "network/ProtectedPaths.h"

using protectedpaths::isPluginPath;
using protectedpaths::isSensitivePath;

TEST(ProtectedPaths, CredentialStoresAreSensitive) {
  EXPECT_TRUE(isSensitivePath("/.crosspoint/wifi.json"));
  EXPECT_TRUE(isSensitivePath("/.crosspoint/opds.json"));
  EXPECT_TRUE(isSensitivePath("/.crosspoint/koreader.json"));
  EXPECT_TRUE(isSensitivePath("/.crosspoint/wifi.json.tmp"));
  EXPECT_TRUE(isSensitivePath("/.CrossPoint/WIFI.json"));
}

TEST(ProtectedPaths, SpellingVariantsCannotDodgeTheMatch) {
  EXPECT_TRUE(isSensitivePath("/.crosspoint/./wifi.json"));
  EXPECT_TRUE(isSensitivePath("//.crosspoint//wifi.json"));
  EXPECT_TRUE(isSensitivePath("/.crosspoint/plugins/../wifi.json"));
  EXPECT_TRUE(isSensitivePath(".crosspoint/opds.json"));
}

TEST(ProtectedPaths, NamesSdFatWouldTrimOrAliasStillMatch) {
  EXPECT_TRUE(isSensitivePath("/.crosspoint/wifi.json."));
  EXPECT_TRUE(isSensitivePath("/.crosspoint./wifi.json"));
  EXPECT_TRUE(isSensitivePath("/ .crosspoint/ wifi.json"));
  EXPECT_TRUE(isSensitivePath("/.crosspoint ./opds.json"));
  EXPECT_TRUE(isSensitivePath("/CROSSP~1/wifi.json"));
  EXPECT_TRUE(isSensitivePath("/.crosspoint/WIFI~1.JSO"));
  EXPECT_TRUE(isSensitivePath("/CROSSP~1/WIFI~1.JSO"));
  EXPECT_TRUE(isSensitivePath("/CROSSP~1"));                 // WebDAV PROPFIND would list the stores
  EXPECT_FALSE(isSensitivePath("/Books/Photos/IMG~1.JPG"));  // too deep to reach a store
  EXPECT_FALSE(isSensitivePath("/Books/a~b.epub"));
}

TEST(ProtectedPaths, EverythingElseStaysReachable) {
  EXPECT_FALSE(isSensitivePath("/.crosspoint/settings.json"));
  EXPECT_FALSE(isSensitivePath("/.crosspoint/library.idx"));
  EXPECT_FALSE(isSensitivePath("/.crosspoint/month-wallpaper.json"));
  EXPECT_FALSE(isSensitivePath("/.fonts/Noto/Noto_14.cpfont"));
  EXPECT_FALSE(isSensitivePath("/Books/wifi.json"));
}

TEST(ProtectedPaths, PluginPathRules) {
  EXPECT_FALSE(isPluginPath("/.crosspoint/plugins/../wifi.json"));
  EXPECT_FALSE(isPluginPath("/.crosspoint/./koreader.json"));
  EXPECT_FALSE(isPluginPath("relative/path"));
  EXPECT_FALSE(isPluginPath("/"));
  EXPECT_TRUE(isPluginPath("/.crosspoint/month-wallpaper.json"));
  EXPECT_TRUE(isPluginPath("/Books/new.epub"));
}

TEST(ProtectedPaths, VaultIncludesPlaintextAndTemporaryFiles) {
  EXPECT_TRUE(isSensitivePath("/Vault"));
  EXPECT_TRUE(isSensitivePath("/Books/../VAULT./notes.txt.tmp"));
  EXPECT_FALSE(isPluginPath("/vault/.encrypt_verify"));
  EXPECT_FALSE(isSensitivePath("/vaulted/notes.txt"));
}

TEST(ProtectedPaths, TotpAndPinStoresAreSensitive) {
  EXPECT_TRUE(isSensitivePath("/totp"));
  EXPECT_TRUE(isSensitivePath("/totp/accounts.dat"));
  EXPECT_TRUE(isSensitivePath("/TOTP/Accounts.DAT"));
  EXPECT_TRUE(isSensitivePath("/security/pin.dat"));
  EXPECT_TRUE(isSensitivePath("/Security./pin.dat"));
  EXPECT_TRUE(isSensitivePath("/Books/../security/pin.dat.tmp"));
  EXPECT_TRUE(isSensitivePath("/SECURI~1/PIN.DAT"));
  EXPECT_FALSE(isPluginPath("/totp/accounts.dat"));
  EXPECT_FALSE(isPluginPath("/security"));
  EXPECT_FALSE(isSensitivePath("/totpbackup/notes.txt"));
  EXPECT_FALSE(isSensitivePath("/Books/security/notes.txt"));
  EXPECT_TRUE(isSensitivePath("/.wh1zw1t-wipe"));  // wipe token
  EXPECT_TRUE(isSensitivePath("/.WH1ZW1T-WIPE."));
}
