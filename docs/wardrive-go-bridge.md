# Wardrive Go on the X4 Classic

The X4C Wardriving tile advertises a Bluetooth bridge while the tile is open. Wardrive Go can connect to the `iosESP-XXXX` device and plot the Wi-Fi access points found by the reader. The phone provides location for its own map and exports. The reader's `/recon/wardrive_*.csv` remains a separate, location-free SD log.

## Use

1. On the X4C, open **Apps → RECON → Wardriving**. Wait for **Wardrive Go: waiting for phone**.
2. In Wardrive Go on the iPhone, connect to the `iosESP-XXXX` board shown in its Bluetooth devices. The reader should show **phone connected**.
3. Press **Start** on the reader. Each Wi-Fi scan sends AP sightings to the phone and continues the SD log. The same BSSID may be sent again on later scans with a new signal reading.
4. Press **Stop** to stop scanning and SD logging. Leave the tile to disconnect Bluetooth and release the radio.

Stopping the stream in Wardrive Go stops the phone feed. In Wi-Fi mode, the reader keeps scanning and writing its SD log until **Stop** is pressed on the reader. In Bluetooth mode, the app's stream stop also stops BLE scanning and the reader's Wi-Fi sweep.

The bridge reports 2.4 GHz Wi-Fi access points by default. In Wardrive Go, switch this board to Bluetooth mode to scan nearby BLE advertisements with their observed addresses, which devices may randomize. The board switches back to Wi-Fi mode when selected in the app or after a reconnect. With dual scan off, one board scans one mode at a time: its Wi-Fi sweep and SD log pause during Bluetooth mode and resume afterward. With dual scan on (the default), see below. Bluetooth discoveries go to the phone, not the reader's Wi-Fi CSV. The bridge does not provide GPS from the reader, Bluetooth Classic inquiry, or firmware updates through the app. The phone feed reports Wi-Fi channels 1–11; the reader scans all supported channels for its SD log, so networks on other channels may appear only in the CSV. The app's channel selection further filters streamed Wi-Fi records. If the phone disconnects, the bridge advertises again while this tile remains open.

## SD log

Files are named by local time from the reader's timezone setting, for example `/recon/wardrive_2026-12-18_152703.csv` (`wardrive_uptime<seconds>.csv` if the clock was never set). Each BSSID is written once per session. The log tracks up to 24,576 networks per session in a 256 KB PSRAM table, then shows **SD log full; new APs are not logged**. The on-screen list shows the first 500; the header count is the full log total. The phone feed does not use the SD row cap, but its bounded queue can drop records if the phone stops accepting notifications.

## Page turner

The bridge and the BLE page turner share the Bluetooth stack. If a page-turner remote is connected or starting, the tile shows **Wardrive Go: page turner is using Bluetooth** and waits. Turn off or disconnect the remote; the bridge starts on its own once Bluetooth is free.

## Hardware check

Confirm that the app finds the `iosESP-XXXX` board, the reader changes to **phone connected**, and nearby APs appear on the app map after **Start**. Switch the board to Bluetooth scan mode in the app and check that a known nearby BLE device appears as a board discovery; the reader should show **scanning Bluetooth for phone**. Switch back to Wi-Fi and confirm AP sweeps resume. Confirm that the SD CSV gains Wi-Fi rows, **Stop** halts new records, and leaving the tile removes the Bluetooth advertisement. Reenter the tile and reconnect once more to check cleanup. If the board connects but the map stays empty, check that **Start** is active on the reader and that the app has iPhone location permission.

## Dual scan (experiment)

`WardriveGoBridge::DUAL_SCAN` (on by default) lets one reader feed both. In Bluetooth mode the reader alternates a 5 s BLE scan with one Wi-Fi sweep, streams `WD:BT` and `WD:AP` records to the phone, and keeps the SD Wi-Fi log running. Wardrive Go documents one scan mode per board, but a hardware test on 2026-12-18 showed it accepts and plots `WD:AP` records from a board in Bluetooth mode: Wi-Fi matched between reader and app (26 and 26), Bluetooth climbed to 20 in the app, and the reader reported 14 devices per BLE scan with 0 dropped. If a future app version rejects the mix, set `DUAL_SCAN` to `false` to restore single-mode behavior.

The reader shows **Last BLE scan: N devices, M dropped** in Bluetooth mode. Dropped above 0 means the phone feed is full and records are being lost.

If the phone stops accepting notifications while BLE records are queued, the next Wi-Fi sweep waits for that queue to drain. The reader remains connected and its queues stay bounded; resume the app stream or reconnect to continue the dual scan.

Test: Start on the reader, switch the board to Bluetooth mode in the app, walk past known APs and a known BLE device for two minutes. Pass when both show up on the app map, the link stays up, and the SD CSV keeps gaining rows. The reader shows **Wardrive Go: Bluetooth + WiFi for phone** in this mode.
