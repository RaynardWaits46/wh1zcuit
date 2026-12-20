# Wh1zcuit

Wh1zcuit is WH1ZW1T's Xteink X4C firmware, built on [CrossPoint Reader](https://github.com/crosspoint-reader/crosspoint-reader). Many of its security tools adapt [Yattsu's Biscuit](https://github.com/yattsu/biscuit) for the X4C's ESP32-S3, buttons, and current CrossPoint codebase. This is an independent project, not an official CrossPoint or Biscuit release.

It combines radio reconnaissance, defensive checks, network diagnostics, and active assessment tools for lab and professional use. The disruptive tests sit behind on-device warnings and are for equipment you own or have permission to test.

## What it runs on

The Xteink X4C is an ESP32-S3 e-reader: an 800x480 black-and-white e-ink screen, physical buttons only, no touch. This firmware uses CrossPoint's X4C reader support and ports security tools from Biscuit, reworked for the X4C's button-only input and static e-ink rendering.

## The tiles

Organized by category.

### RECON
| Tile | What it does |
|------|--------------|
| Wardriving | Logs nearby Wi-Fi access points to SD and streams Wi-Fi and BLE sightings to Wardrive Go over Bluetooth; the phone supplies location for its map and export |

The Wardrive Go bridge reports channels 1 through 11 to the phone. The reader's SD log can include networks on other supported channels. The bridge can alternate Wi-Fi sweeps and BLE scans when Wardrive Go selects Bluetooth mode. See [Wardrive Go setup and limits](docs/wardrive-go-bridge.md).

### DEFENSE
| Tile | What it does |
|------|--------------|
| Tracker Detector | Spots BLE trackers (AirTags and similar) following you |
| Network Monitor | Watches for rogue APs and evil-twin activity |
| Network Guard | Checks whether the WiFi you joined is lying to you (captive portal, DNS tampering, TLS interception, open peers), plus Tripwire: a pocket honeypot that logs anyone probing the reader |
| Security Sweep | Counter-surveillance sweep of nearby radios |
| Ghost Mode | MAC randomization, RF kill, and a dead-man wipe |
| SD Encryption | AES-256 encryption for files in an on-device vault |
| PIN Security | A PIN gate for the tool menu, with a duress PIN and auto-wipe |

### COMMS
| Tile | What it does |
|------|--------------|
| BLE Leash | Proximity alerting (Near/Mid/Far) for a paired BLE device |

### TOOLS
| Tile | What it does |
|------|--------------|
| Authenticator | TOTP 2FA codes (RFC 6238) |
| Cipher | ROT13, Caesar, Vigenere, XOR, Atbash, Base64 |
| DNS Lookup | Resolve a hostname, with timing |
| Ping | TCP reachability test with loss and RTT stats |
| HTTP Client | GET a URL and read the response |
| QR Generator | Encode text or URLs, with a saved-links list |
| mDNS Browser | Discover LAN services by type, with CSV export |

### OFFENSE
| Tile | What it does |
|------|--------------|
| Host Scanner | Sweeps a LAN for hosts and open ports |
| Deauther | Tests client disconnection on one selected Wi-Fi AP channel |
| Captive Portal | Serves a chosen HTML page from SD on a local test AP and logs submitted fields to SD |
| BLE Spam | Runs Apple Actions, Android Fast Pair, Windows Swift Pair, and Samsung Buds advertisement tests |

## Active testing tools

Deauther, Captive Portal, and BLE Spam show an authorization warning before starting. Use these tools only on networks and devices you own or have explicit permission to test. Captive Portal stores form values in plaintext on the SD card; use synthetic credentials. The current build does not include Beacon Flood or SSID Clone. See [Deauther](docs/deauther.md), [Captive Portal](docs/captive-portal.md), and [BLE Spam](docs/ble-spam.md) for behavior and limits.

## Install

The easiest way: open [flash.wh1zw1t.dev](https://flash.wh1zw1t.dev) in desktop Chrome or Edge, connect the X4C with a data cable, and install. The page checks the reader's partition layout before writing anything, shows the SHA-256 of every file it installs, and links the exact source commit. Leave "erase device" unchecked for a normal install; checking it wipes the tool PIN and authenticator accounts (books, settings, and Wi-Fi live on the SD card and survive either way).

Don't use the upstream CrossPoint web flasher for this firmware. It writes the inactive OTA slot, and a stale image can keep booting.

## Build from source

Built with PlatformIO.

```bash
pio run -e x4c                  # dev build (debug logging, SD firmware install enabled)
pio run -e x4c -t upload        # build and flash over USB
pio run -e x4c-gh_release       # release configuration (what the web flasher ships)
```

CI runs clang-format and cppcheck on every push.

## Security notes

- SD Encryption (`BV03` format) authenticates each encrypted file with HMAC-SHA256 before AES-256-CBC decryption. The tag also covers the file's own name, so locked files can't be swapped or renamed into each other undetected (a case-only rename still opens). PBKDF2-HMAC-SHA256 (100,000 iterations) turns the passphrase and a random vault salt into one key, which HMAC splits into separate encryption and authentication keys.
- The vault takes a passphrase of 10 to 64 characters, not a short PIN: anyone holding the card can test guesses offline against `.encrypt_verify`, so length is the real protection. Changing the passphrase asks for the new one twice. Back up the whole `/vault` folder directly from the SD card, including `.encrypt_verify`.
- On a fresh vault, select Encrypt to set the passphrase, then select Encrypt again and re-enter it to lock the files. The tile accepts up to 32 files per operation and 32 KiB per plaintext file. Only visible, top-level `.dat`, `.cfg`, `.csv`, `.json`, and `.txt` files qualify, regardless of extension case. Other files stay as they are. It closes and renames the output before removing the source. If both copies or a temporary file remain after an interruption, back up the folder and check the copies. Move any top-level `.tmp` file out of the vault before retrying. Deleting a file from an SD card does not securely erase its former contents.
- The tile tells you when there's nothing to do. Decrypt or Change passphrase before a passphrase exists shows "No passphrase set. Choose Encrypt to set one." Decrypt with no locked files shows "No locked files found in /vault," and Encrypt with nothing eligible shows "No files to encrypt in /vault." "Vault verification file unavailable" means the tile couldn't use `.encrypt_verify`: it's missing while locked files are on the card, the vault folder couldn't be scanned, or the first Encrypt couldn't write a new one. Check the card, back up `/vault`, and try again.
- Earlier test builds wrote `BENC` and `BV02` files that this version can't open. To start fresh, move the entire old vault, including hidden files, to a backup and open SD Encryption with an empty vault.
- The PIN gate holds its unlock only while the device is awake. Deep sleep clears it, so it re-locks on wake.
- The PIN record, the failed-attempt count, and TOTP secrets live in the reader's internal flash, not on the SD card. Pulling, blanking, or swapping the card can't skip the PIN, and File Transfer can't reach them. If the PIN record, the attempt count, or the wipe marker can't be read, the tool menu stays locked and accepts no attempts; a read error never starts a wipe. Older builds kept both on the card. The first boot moves them into internal flash, reads each one back in full, then deletes only the old file (and its folder, if nothing else is in it). Until a card PIN is imported, it still guards the menu; one that can't be read keeps the menu locked. If the stored authenticator accounts can't be read, the Authenticator shows that instead of an empty list and blocks changes until they read cleanly or you choose Reset. Internal flash isn't encrypted, so someone holding the reader with a USB cable could still dump it.
- The duress PIN and the optional auto-wipe clear tool data only (recon captures, the vault, TOTP accounts, the PIN), never your books. Each wipe is tied to the card it started on: a random token is written to that card and to internal flash before anything is deleted. If a wipe is interrupted, the reader stays locked and finishes it only on a card carrying the same token. Boot with a different card and that card is left untouched; the menu says "Insert the original card." The PIN is erased last. A card counts as cleaned only when its folders list cleanly and the deleted items are gone, so an unreadable entry never passes for a deleted one. If the original card is lost for good, the only way out of that lock is a full erase from the web flasher. While a wipe is pending, the boot-time migration of old card files is skipped entirely, so a different card's files are never read for import, imported, or deleted. The failed-attempt count survives a reboot, and an attempt that can't be counted locks the gate instead of counting toward auto-wipe. A duress PIN can't be set to the same value as the PIN, or the reverse, because the gate checks the PIN first and the duress PIN would never fire. A reader with an older record where they match is told so in PIN Security; clear the duress PIN and set a different one.
- The Arduino startup code normally formats the whole internal-flash (NVS) partition when it finds it full or in a newer format. That would erase the PIN, the attempt count, an unfinished wipe, and the authenticator accounts before the gate runs. This build refuses that format (`NvsGuard.cpp`). NVS then stays unavailable, and the tool menu stays locked with "Storage error: locked." To recover, deliberately erase the reader from the web flasher (erase checked), which removes the PIN and authenticator accounts.
- Ghost Mode's quick wipe and dead-man wipe count as done only when `/recon` verifiably lists as gone. Otherwise the dashboard shows "Wipe incomplete: check the SD card," and the dead-man timer stays armed. Ghost Mode saves its settings only when you change one, so leaving it after a wipe doesn't recreate `/recon`.
- File Transfer's hotspot uses a new WPA2 password every session, shown on screen and in the join QR code. `/vault`, `/totp`, `/security`, and the saved Wi-Fi, OPDS, and KOReader credentials are blocked on every transfer path (web, WebDAV, plugins), including FAT case and 8.3 short-name spellings. On your own Wi-Fi network, File Transfer still has no login, so anyone on that network can reach the card's other files while it's open.
- Over-the-air updates are off. The inherited updater pulled upstream CrossPoint releases without checking certificates or signatures. Public release builds (`x4c-gh_release`) also leave out SD card firmware install, both the Settings > SD Card Firmware Update item and the Down + Power recovery picker; holding Down at power-on boots normally. That installer checks an image for integrity, not for who built it, and a file can reach the card from anyone on your network through File Transfer. Update a release build through the web flasher. Development builds (`x4c`, `default`) keep SD install, enabled by `-DCROSSPOINT_ENABLE_SD_FIRMWARE_UPDATE`.
- Packet Monitor stops recording and shows "REC stopped: SD write failed" on the first short write, so a full card can't look like it's still capturing.
- PIN, wipe, TOTP, and NVS-erase diagnostics are debug-level only, and they compile out of release builds (`LOG_LEVEL=1`), so no PIN or duress event prints over USB. Other code still prints at that level. For example, the display SDK reports its NVS panel calibration (`hw_calib`/`screenType`); it carries no PIN or account data.

## Testing

Every change goes through three gates before it merges: host unit tests, cppcheck, and a run on real X4C hardware.

```bash
~/.pio-venv/bin/pio check -e x4c --fail-on-defect low --fail-on-defect medium --fail-on-defect high
cmake -S test -B build/test-ninja -G Ninja && cmake --build build/test-ninja && ctest --test-dir build/test-ninja
```

### SD Encryption (BV03), verified 2026-12-09

Merged in PR #14 (`fix/sd-vault`) and PR #15 (`fix/vault-messages`), develop tip `da3add41`.

**Automated:** ctest passed 1177 of 1177 and cppcheck reported no defects at low, medium, or high. The vault has 14 dedicated tests in `test/sd_encryption/`:

| Test | What it proves |
|------|----------------|
| `SdVaultCrypto.MatchesIndependentFormatVector` | Output matches a vector computed outside this codebase, so the format isn't just self-consistent |
| `SdVaultCrypto.RoundTripsEveryBlockBoundaryAndMaximumFile` | Lengths 0, 1, 15, 16, 17, 31, 32, and both sides of the 32 KiB maximum come back byte-for-byte |
| `SdVaultCrypto.RejectsModifiedRecordAndOlderMagicBeforeWritingPlaintext` | A flipped bit, or a `BENC`/`BV02` file, fails the MAC before any plaintext is written |
| `SdVaultCrypto.RecordOpensOnlyUnderItsOwnName` | A record under another file's name, or with a suffix added, is rejected; a case-only rename opens; empty and over-255-character names are refused |
| `SdVaultCrypto.SaltAndPassphraseBothAffectKeys` | Changing either input changes the derived keys |
| `SdVaultCrypto.EncryptionAndAuthenticationKeysDiffer` | The AES key and the HMAC key are never the same bytes |
| `SdEncryption.PassphraseLengthRules` | 9 characters refused, 10 and 64 accepted, 65 refused |
| `SdEncryption.EligibleExtensionsMatch`, `IneligibleExtensionsRejected`, `RecognizesFatExtensionCase` | Only the five listed extensions qualify, in any case |
| `SdEncryption.BencDetection` | Locked files are recognized by name |
| `SdEncryption.FailedPublicationPreservesSource`, `SuccessfulPublicationRemovesSource` | The source file is removed only after the output is closed and renamed; any failure leaves the source in place |
| `SdEncryption.InterruptedWritesAndDestinationNames` | Leftover `.tmp` files are detected in any case, and a `.benc` only decrypts to an eligible name |

**Hardware**, on an X4C with a spare FAT32 card. Test files were a 16-byte `small.txt` (the size that used to lose data) and a 32 KiB `big.txt`, with SHA-256 hashes recorded first.

| Check | Expected | Result |
|-------|----------|--------|
| First Encrypt on an empty vault | Sets the passphrase, writes `.encrypt_verify`, locks nothing | Pass |
| Second Encrypt | "Encrypted, 2 file(s)"; `big.txt.benc` 32852 B, `small.txt.benc` 100 B | Pass |
| Decrypt with the wrong passphrase | "Unable to unlock vault"; nothing written | Pass |
| Swap the two `.benc` filenames, then Decrypt | Error; both `.benc` files left untouched | Pass |
| Swap back, rename `small.txt.benc` to `SMALL.TXT.benc`, then Decrypt | Both files unlock | Pass |
| Hash the unlocked files | Both SHA-256 hashes match the originals | Pass |
| Set a 9-character passphrase | Refused | Pass |
| Change passphrase with a mismatched confirm entry | "Passphrases did not match" | Pass |
| Change passphrase correctly, then Encrypt with the new one | "Passphrase changed," then "Encrypted, 2 file(s)" | Pass |
| Decrypt twice in a row | Second run shows "No locked files found in /vault" | Pass |
| Encrypt with an empty vault | "No files to encrypt in /vault" | Pass |
| Delete `.encrypt_verify` with no locked files, then Decrypt and Change passphrase | "No passphrase set. Choose Encrypt to set one" | Pass |

### Release blockers (`fix/release-blockers`), Dec 9 to 11, 2026

Branch `fix/release-blockers` off develop `da3add41`, uncommitted at the time of writing. It fixes the blockers from Codex's Dec 9 review and four follow-up review rounds:
- OTA trust
- File Transfer exposure of TOTP seeds and the PIN config
- a PIN gate that failed open
- TOTP loader validation
- duress wipe error handling
- Packet Monitor short writes

**Where the logic lives.** Storage decisions are in header-only modules with no hardware calls, so every fault can be injected in host tests:

| File | Role |
|------|------|
| `src/activities/apps/recon/PinStore.h` | PIN record, attempt counter, card-bound wipe (marker + card token), boot migration order |
| `src/activities/apps/recon/TotpStore.h` | Authenticator store format, load states, legacy import |
| `src/activities/apps/recon/CardFiles.h` | SD rules: "missing" only after a clean folder listing, failed deletes honored |
| `src/activities/apps/recon/DeviceStore.cpp` | Real NVS and SD adapters, full readback on every write, verified erase |
| `src/network/ApPassword.h` | Hotspot password from random bytes, no modulo bias |
| `src/network/ProtectedPaths.h` | Blocked transfer paths, now including `/totp`, `/security`, `/.wh1zw1t-wipe` |
| `src/activities/apps/recon/NvsGuard.h` / `.cpp` | Refuses a whole-partition NVS erase (linker `--wrap=esp_partition_erase_range`, `platformio.ini` `[base]`) |

**Automated results**

| Run | Tree | Device build | cppcheck | Host tests |
|-----|------|--------------|----------|------------|
| Codex, Dec 10 | Round 2 (NVS storage, fail-closed reads) | Pass | No defects | 1,213 / 1,213 |
| Codex, Dec 10 | Round 3 (card-bound wipe, tri-state SD) | Pass | No defects | 1,222 / 1,222 |
| Ian, Dec 11 | Round 4 (recovery fixes) plus step logging | Pass (flashed) | Not run | Not run |
| Codex, Dec 11 | Round 4 plus debug-only logging | Pass | No defects (`-e x4c`, and the default env) | 1,227 / 1,227 |
| Codex, Dec 11 | Round 5 with Ghost Mode exit-time save removed (ELF `60c611960f49…`) | Pass | No defects (`-e x4c`) | 1,229 / 1,229 |
| Codex, Dec 11 | Final review: x4c, x4c-gh_release, both NVS fault builds | Pass (4 envs) | No defects (`-e x4c`) | 1,229 / 1,229. No-go on one P1 (same-session unreadable marker), fixed in round 5.2 |
| Codex, Dec 12 | Round 5.2: unreadable marker after an unfinished wipe locks the current gate session (x4c ELF `d91c3b55c99c…`) | Pass (x4c, x4c-gh_release, both NVS fault builds) | No defects (`-e x4c`) | 1,233 / 1,233. Go for commit and merge |

New and changed suites (host, fault-injected):

| Suite | Tests | What it covers |
|-------|-------|----------------|
| `PinStore` (`test/pin_lock/PinStoreTest.cpp`) | 28 | Unreadable or malformed marker never wipes; nothing deleted until card token and marker are durable; interrupted wipe never touches another card; failure at every cleanup step stays locked and resumable; commit-then-readback-failure keeps the card token; after an unfinished wipe, an unreadable marker locks the current session (only a verifiably clear marker re-prompts); boot skips migration while a wipe is pending; attempt counter persistence, including a 5th attempt that can't be stored; legacy PIN import, power cut, conflict, malformed file |
| `PinLock` | 8 | Record parsing, flag consistency, legacy size, gate fails closed; duress and normal PIN must differ in both directions; only a whole-NVS erase is refused |
| `TotpStore` | 10 | Store validation; New only when verifiably empty; unfinished import blocks changes; import, power cut, conflict, malformed legacy, unknown store state |
| `Totp` | 3 | RFC vectors plus stored-account validation |
| `CardFiles` (`test/card_files/`) | 6 | Unreadable folder is Error not Missing; legacy cleanup keeps unrelated files; failed delete honored; token write read back and compared |
| `ApPassword` (`test/ap_password/`) | 4 | 12 unambiguous symbols, biased bytes skipped, fails when randomness runs out, every symbol reachable |
| `ProtectedPaths` | 7 | Adds `/totp`, `/security`, and the wipe token, in every case, alias, and trimmed spelling |

Not covered by host tests: real NVS readback and real SD folder listing. Those are exercised by the hardware run below.

**Hardware, Dec 10 to 11, run by Ian on the dev `x4c` build (rounds 3 and 4; not yet on round 5)**, with two throwaway cards (CARDA, CARDB) prepared on the previous firmware so they held legacy `/security/pin.dat` and `/totp/totp.dat`:

| Check | Expected | Result |
|-------|----------|--------|
| First boot on the new build with CARDA | PIN and authenticator account kept; `pin.dat` and `totp.dat` deleted; `/totp/keep.txt` and `/security/keep.txt` and their folders kept | Pass |
| Duress PIN with `/vault/test.txt` locked on the Mac | Wipe stops partway; "Storage error: locked"; no further attempts | Pass |
| Boot with CARDB (legacy `totp.dat`, `keep.txt`, `sentinel.txt`) | "Insert the original card"; CARDB's `totp/totp.dat`, `totp/keep.txt`, `sentinel.txt` unchanged | Pass: SHA-256 of those three files identical before and after; `totp.dat` still present. Other files weren't hashed. |
| Unlock the file, boot with CARDA | Wipe finishes; menu opens with no PIN; `/vault`, `/totp`, `/security` gone | Pass |
| PIN set, boot with a blank FAT32 card | Tool menu still asks for the PIN | Pass |
| 2 wrong PINs, reboot, 1 more | "Wrong PIN (3/5)" | Pass |
| File Transfer > Create Hotspot | Password and QR shown; phone joins by QR; `/totp` and `/security` not listed | Pass for the listing. Direct requests to those paths weren't tried (covered by `ProtectedPaths` tests only). |
| Settings | No "Check for updates" | Pass |
| Clean duress wipe with an account stored | Menu opens empty; Authenticator empty | Pass |
| Interrupted then resumed wipe, with step logging | Account erased and verified on the first attempt; resume erases counter, PIN record, marker in order, each verified; Authenticator `load: ... 0 account(s)` | Pass |

**Hardware, Dec 11, round 5 dev build, run by Ian:**

| Check | Expected | Result |
|-------|----------|--------|
| First boot after flashing round 5 with erase unchecked | Stored PIN and authenticator account survive | Earlier run passed with unverified image identity. On verified app0, the `Round5` account survived. No PIN was enrolled for that flash. |
| PIN Security: set a duress PIN equal to the PIN | "Must differ from the PIN"; nothing saved | Pass on verified app0 (Ian, Dec 11). |
| Change PIN to the duress PIN's value | "Must differ from duress PIN"; old PIN still opens the menu after a reboot | Pass on verified app0 (Ian, Dec 11). |
| Ghost Mode quick wipe with a file locked on the Mac | "Wipe incomplete" | Pass on the current build. The other files were removed, `locked.txt` and `/recon` remained, and the dashboard showed "Wipe incomplete." (An earlier run was inconclusive: the lock never reached the card.) |
| Unlock, wipe again, then reinsert the card, open Ghost Mode without changing settings, and power off from its dashboard | `/recon` is gone and stays gone | Pass on the current build. Ian's investigation attributes an earlier failure to an older image: after an install with the upstream CrossPoint web flasher, a flash read showed `otadata` selecting app1, and neither slot held the current build. The read can't show which slot ran during that earlier revisit. |
| NVS fault build `x4c-nvsfault-nofreepages` (every `nvs_flash_init` returns `ESP_ERR_NVS_NO_FREE_PAGES`), tool menu opened twice across a sleep and wake | "Storage error: locked"; whole-NVS format refused | Pass. Both attempts logged `PIN storage unreadable (boot-time NVS format refused)` and `TEST BUILD: ESP_ERR_NVS_NO_FREE_PAGES injected into 1 nvs_flash_init call(s); format refused: yes`. |
| Normal `x4c` build reinstalled with erase unchecked after that fault build | Same PIN opens the menu; `Round5` still present | Pass. Log: `gate: normal PIN accepted`, then TOTP `load: result 1 ... 1 account(s)`; Ian confirmed `Round5` on screen. |
| NVS fault build `x4c-nvsfault-newversion` (every `nvs_flash_init` returns `ESP_ERR_NVS_NEW_VERSION_FOUND`), tool menu opened three times across a sleep and a full power cycle | "Storage error: locked"; whole-NVS format refused | Pass. Every attempt logged `TEST BUILD: ESP_ERR_NVS_NEW_VERSION_FOUND injected into 1 nvs_flash_init call(s); format refused: yes`. Boot also skipped legacy card migration because the wipe marker was unreadable. |
| Normal `x4c` build reinstalled with erase unchecked after that fault build | Same PIN opens the menu; `Round5` still present | Pass. `gate: normal PIN accepted` on two boots (version `2.0.0-dev-fix/release-blockers-da3add41`); Ian confirmed `Round5` in Authenticator. |

**Running image for the Ghost Mode and PIN collision checks.** Flashed with `pio run -e x4c -t upload`. A flash read afterwards showed `otadata` selecting app0 (sequence 1), and app0's ELF SHA-256 was `60c611960f49f370b8e9de7518b356339b93f62afd2b688eb2170dc60af194b1`, matching the build. The `Round5` authenticator account survived the flash with erase unchecked. No PIN was enrolled at flash time. Ian confirmed the `Round5` account was still present after both PIN collision checks.

**Unexplained, not reproduced.** In the first interrupted-wipe run, the authenticator account was still listed after the resumed wipe finished. Review found no fault on that path. The same sequence with step logging erased the account and verified it. The cause is unknown, and it's recorded here as not reproduced, not as fixed.

**Known limits, by design.** Internal flash isn't encrypted (flash encryption is off), so a USB flash dump can read the PIN hash and TOTP seeds. File Transfer on an existing Wi-Fi network has no login. If a wipe is interrupted and the original card is lost, only a full erase from the web flasher clears the lock. The same applies if internal flash (NVS) ever becomes unusable. A full erase from the web flasher deliberately destroys the PIN, the attempt count, any pending-wipe record, and the authenticator accounts, so keep recovery codes or a second authenticator.

**Release status.** The release blockers above are closed. Wh1zcuit was released Dec 14, 2026 through [flash.wh1zw1t.dev](https://flash.wh1zw1t.dev) as `2.0.0-90-g0bccf8f4` (commit `0bccf8f4`), after its hardware checklist passed on the exact release folder. Repeat the automated gates and the hardware checklist whenever the firmware changes.

**Re-testing the NVS guard.** Don't zero or erase the NVS region to test this. That destroys the enrolled data before boot, and ESP-IDF can reclaim corrupt pages one at a time without reaching the whole-partition erase. Instead, use the test-only builds `x4c-nvsfault-nofreepages` and `x4c-nvsfault-newversion` (`NvsFaultInject.cpp`, wrapped `nvs_flash_init`). They inject each startup error (`ESP_ERR_NVS_NO_FREE_PAGES`, `ESP_ERR_NVS_NEW_VERSION_FOUND`). The real `nvs_flash_init` never runs, so every NVS open fails with `NOT_INITIALIZED` and nothing in NVS can be read or changed; the Arduino core's whole-partition erase is what the guard refuses. Install them with `pio run -e <env> -t upload` only; release builds use `x4c-gh_release`. The debug log shows a `TEST BUILD:` line with the injected code and `format refused: yes`. Pass when the tool menu stays locked during the fault, and when the same PIN and authenticator account still work after the normal build is reinstalled with erase unchecked. The linked X4C startup call should resolve to `__wrap_esp_partition_erase_range`.

**Dev builds:** install with `pio run -e x4c -t upload`, not the upstream CrossPoint web flasher.

### SD firmware install removed from release builds (`fix/release-no-sd-install`), Dec 13, 2026

**Why.** A Dec 12 review found that the SD installer checks an image for integrity but not for who built it. It rejects a conflicting board tag, but untagged images pass, and it checks the SHA-256 trailer only when the image declares one. It also validates and writes in separate reads: the writer reopens the file and switches the boot slot without comparing what it wrote to what it validated. Anyone on the same Wi-Fi network can put a file on the card through File Transfer, and the confirmation screen shows only a filename, so a PIN can't fix this.

**Change.** `-DCROSSPOINT_ENABLE_SD_FIRMWARE_UPDATE` is set only in the `default` and `x4c` dev envs (the `x4c-nvsfault-*` envs inherit it). Without it, the Settings item, its dispatch handler, and the Down + Power recovery picker are compiled out (`SettingsActivity.cpp`, `main.cpp`), and Down + Power boots normally.

| Check | Expected | Result |
|-------|----------|--------|
| `pio run -e x4c` and `-e x4c-gh_release` | Both build | Pass (Ian, Dec 13) |
| Release ELF: `nm -C` for `SdFirmwareUpdateActivity`, `flashFromSdPath`, `validateImageFile` | None | Pass: none. The same `nm` found 21 matches in the `x4c` ELF. The "SD Card Firmware Update" label is still in both binaries because every translation string compiles in. |
| `pio check` on `x4c-gh_release` and `x4c`, fail on low/medium/high | No defects | Pass, both envs |
| Host suite (ctest) | All pass | 1,233/1,233 |
| Dev `x4c` on the reader: Settings | SD Card Firmware Update listed | Pass |
| Dev `x4c` on the reader: hold Down, press Power | SD firmware picker opens | Pass. The picker has no way back out (it replaces startup routing); power-cycle to leave. Dev builds only. |
| Release candidate on the reader: Settings, and Down + Power | No SD item; normal boot | Pass on `x4c-gh_release` at `bfcc24d1`, installed from flasher candidate `flash-fwbfcc24d1-sitef8a6f547` (Ian, Dec 13). Still absent after an erase-checked install. App0 read-back matched the shipped app (`f76d950f…339f`). |

### Previous public release: attack tools absent, Dec 13, 2026

The Dec 13 release removed Deauther, Captive Portal, and the BLE Spam and BLE Beacon placeholders, along with their strings, tests, and the raw-frame Wi-Fi helper. The checks below describe that release, not the current source.

| Check | Expected | Result |
|-------|----------|--------|
| `x4c` and `x4c-gh_release` ELFs: `nm -C` for `DeautherActivity`, `CaptivePortal`, `transmitRawFrameAtChannel`, `esp_wifi_80211_tx` | None | None in either; `HostScannerActivity` present in both |
| `pio check` on both envs, fail on low/medium/high | No defects | Pass |
| Host suite (ctest) | All pass | 1,230/1,230 (the 3 Captive Portal tests went with it) |
| Dev `x4c` on the reader | OFFENSE shows Host Scanner only; Host Scanner works | Pass (Ian, Dec 13) |
| Release candidate `flash-fw0bccf8f4-site3e724c23` on the reader | OFFENSE shows Host Scanner only; no SD item; Down + Power boots normally; app0 read-back matches `67f9b050…28a1` | Pass (Ian, Dec 13). The packaged app has no "deauther" or "captive portal" strings. |

## Credit and license

[CrossPoint Reader](https://github.com/crosspoint-reader/crosspoint-reader) and its contributors provide the e-reader base and X4C hardware support, using the FreeInk SDK. [Yattsu's Biscuit](https://github.com/yattsu/biscuit) and its contributors provided the feature designs and original implementations behind many of the RECON, DEFENSE, TOOLS, and OFFENSE tiles. This fork adapts that work to current CrossPoint on the ESP32-S3. [ESP32 Marauder](https://github.com/justcallmekoko/ESP32Marauder) by Just Call Me Koko informed BLE Spam's Apple Actions mode. Network Guard and the Wardrive Go bridge are additions in this fork.

Upstream files retain their own licenses. The combined firmware executable is distributed under GPLv3 because it includes wolfSSL; see [firmware license notes](licenses/README.md) and the license bundled with each flasher release.

## About

I'm Raynard Waits (WH1ZW1T). I build and write about hands-on security tooling and detection engineering.

This was an AI-assisted build: I set the scope and the security boundaries, drove the porting and the design decisions, and used AI to speed up the C++ work. Every tile was built, cppcheck-clean, and verified on real hardware before it merged.
