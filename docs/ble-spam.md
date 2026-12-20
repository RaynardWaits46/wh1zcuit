# X4C BLE Spam test

The OFFENSE > BLE Spam tile sends Apple Actions advertisements based on Marauder's
Sour Apple mode, plus Android Fast Pair, Windows Swift Pair, and Samsung Buds
formats from Yattsu's `BleSpamActivity`. Apple Actions changes its payload
and random static address once per second. The three Yattsu formats stay on air
while selected. Cycle through all rotates the four formats every two seconds.
Advertising runs at a 40 ms interval. It uses the X4C's NimBLE stack and waits
for the BLE page turner to release the radio before starting. Back stops
advertising and releases NimBLE.

The on-screen payload count is the number of advertisement data changes accepted
by NimBLE, not a count of packets received by another device. Update failures
are shown separately. Whether a phone or computer displays a pairing prompt
depends on its software and settings.

For a hardware check, start with one format near a device you own, confirm that
the payload count reaches one while failures stay at zero, and check the
corresponding payload with a separate BLE scanner. The count should rise in
Cycle through all. After Stop, confirm that the reader's BLE page turner works
again.

Apple Actions has manufacturer ID `0x004C` and no local name. Windows mode has
manufacturer ID `0x0006` and a `Device_XXXX` local name. An iOS scanner may
retain the Windows name for the same BLE address. CoreBluetooth on iOS also omits
Apple `0x004C` manufacturer data from scan results, so a blank manufacturer
field on the iPhone does not verify or disprove the Apple packet. Check it with
a macOS, Android, or Windows
scanner that exposes manufacturer data. This iOS restriction is documented in
the [BTLEmap paper](https://tuprints.ulb.tu-darmstadt.de/17839/1/wisec20-btlemap-demo-author.pdf).

Apple Actions uses Marauder's `0F 05 C0` action format most of the time and
its shorter `07 0F` device format occasionally. To repeat the hardware check,
run Apple Actions near an unlocked iPhone, confirm prompts appear, and check
that `Update failures` remains zero and Stop returns control without a crash.

On the X4C hardware test with an unlocked iPhone, the earlier Apple Proximity
format produced no prompts. Apple Actions produced about five prompts in a
short run. Neither mode crashed during this comparison. Apple Proximity was
removed from the tile after this test. Other phones may behave differently.

A saved dump from the 2.5.1 build showed a null host-timer callback while
NimBLE was shutting down. The firmware uses NimBLE-Arduino 2.5.2, which fixes
host-timer deinitialization while the timer may still be active. Verify on the
X4C by starting and stopping each format several times, then switching back
to the BLE page turner.
