# Device-Linkage Artifacts on Windows and macOS (phones, tablets, wearables, USB storage, cameras)

Note: blog.elcomsoft.com and rootguard.gitbook.io could not be fetched in this session (network allowlist). Claims from them rely on search snippets only. Items from practitioner knowledge that I could not source in this session are under Gaps, marked "unsourced".

## iTunes/Finder/Apple Devices backups and lockdown pairing records

### Takeaway
iOS backups on Windows sit in one of two MobileSync\Backup paths, depending on whether iTunes/Apple Devices came from the Microsoft Store or was the desktop installer. Each backup folder (named by UDID) holds Info.plist (plaintext device identity), Manifest.db/Manifest.plist (file map, encryption flag and keys). Lockdown pairing records (%ProgramData%\Apple\Lockdown, /var/db/lockdown) show that a device trusted this computer, and under narrow conditions they can be used to acquire that device.

### Cited Findings
- Microsoft Store iTunes / Apple Devices backup path: `C:\Users\<User>\Apple\MobileSync\Backup`. Desktop (legacy installer) path: `C:\Users\<User>\AppData\Roaming\Apple Computer\MobileSync\Backup`. Guides recommend checking both. — [Apple Community thread](https://discussions.apple.com/thread/256065034); [MobileTrans guide](https://mobiletrans.wondershare.com/iphone/how-to-find-iphone-backups-stored-on-computer.html); [Apple Support 108809](https://support.apple.com/108809)
- Finder, iTunes and Apple Devices all store backups at a fixed path, and none of them lets the user change it in the app. (Symlinks and junctions are a known workaround, so check for redirected folders.) — [iMazing](https://imazing.com/guides/how-to-find-your-itunes-backup-location)
- Backup metadata: Info.plist is plaintext. Manifest.db is SQLite and maps file hashes to device paths, with domain and metadata. In encrypted backups, Manifest.db is encrypted with the ManifestKey (wrapped, protection class 4), which is stored in Manifest.plist. — [The iPhone Wiki: ITunes Backup](https://theiphonewiki.com/wiki/ITunes_Backup)
- Lockdown (pairing) records are created the first time an iOS device connects to a PC with iTunes and taps "Trust". Locations: `%ProgramData%\Apple\Lockdown` (Windows Vista through 10) and `/var/db/lockdown` (macOS, access restricted). A record can be copied to another machine to re-establish pairing. — [ElcomSoft via Forensic Focus](https://www.forensicfocus.com/articles/forensic-implications-of-ios-lockdown-pairing-records/)
- A pairing record allows a logical or backup acquisition of a locked device only if the record has not been revoked and the device was unlocked at least once since boot (AFU). iOS 8 invalidated earlier pairings, and a factory reset breaks trust. — [ElcomSoft blog](https://blog.elcomsoft.com/2016/11/acquisition-of-a-locked-iphone-with-a-lockdown-record/)

### Inferences
- The backup folder name is the device UDID. It matches the UDID in the lockdown record filename (`<UDID>.plist`), so the two artifacts can be tied to the same device.
- Even without a backup, a lockdown record proves a specific device was paired. It is also a lead for acquiring that device.

### Gaps
- Unsourced (standard practitioner knowledge, verify): Info.plist fields include Device Name, Product Type, Serial Number, IMEI/MEID, Phone Number, ICCID, Last Backup Date, Target Identifier (UDID), iTunes version and installed applications. Manifest.plist has `IsEncrypted`. Status.plist has backup state and date.
- Unsourced: the macOS backup path is `~/Library/Application Support/MobileSync/Backup/`. Lockdown plists include HostID, SystemBUID, the host/device certificates and the EscrowBag. `SystemConfiguration.plist` in the Lockdown folder holds the host SystemBUID.
- I could not confirm whether the Apple Devices app (2024+) writes lockdown records to the same ProgramData path as iTunes. One snippet limited the documented range to "Vista–10".

## Windows device artifacts (USB/MTP/Bluetooth/Phone Link/Android)

### Takeaway
Mass-storage devices appear in USBSTOR, USB, MountedDevices and setupapi.dev.log, and in Partition/Diagnostic 1006 (Windows 10+). Phones and cameras that use MTP/PTP usually do not appear in USBSTOR. Look instead in SWD\WPDBUSENUM, Windows Portable Devices and the WPD/MTP event logs. Phone Link (formerly Your Phone) caches SMS, contacts and photos from the linked phone. A user's `.android\adbkey` shows that ADB was used to authorize Android devices.

### Cited Findings
- MTP phones (iPhone and Android) do not appear in USBSTOR because the phone OS mediates access. Their connection history, friendly names and Device Container IDs are usually in `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM`, though this varies by vendor and build. — [ElcomSoft, Feb 2026 (snippet)](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
- Event logs for MTP/portable devices: WPD-MTPClassDriver/Operational, DeviceSetupManager/Admin, and System (UserPnp provider). — [ElcomSoft, Feb 2026 (snippet)](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
- `Microsoft-Windows-Partition%4Diagnostic.evtx`, Event 1006: logs serial number, manufacturer, model, disk size and timestamp, and can include raw VBR data from which the Volume Serial Number can be carved (FAT/exFAT/NTFS offsets). A connect and a disconnect must be told apart by field content. The log can be cleared by major OS updates. Event logs use local time while the registry uses UTC. Corroborate with Kernel-PnP 400/410 and USBSTOR. Tools: Partition-4DiagnosticParser, USBDriveLog, Get-WinEvent. — [NCST blog](https://blog.ncst.com/usb-forensics-recover-more-volume-serial-numbers-with-the-windows-10-partition-diagnostic-event-log1678811064); [NSFOCUS](https://blog.nsfocus.net/win10usb/); [Windows IR blog 2022](https://windowsir.blogspot.com/2022/05/usb-devices-redux.html?m=0)
- EMDMgmt (ReadyBoost key, SOFTWARE hive) is a legacy source of volume serial numbers. LNK files are more reliable for tying a volume to file access. — [RootGuard cheatsheet (snippet)](https://rootguard.gitbook.io/cyberops/defensive-security/dfir/window-forensics/usb-device-and-external-storage-dfir-workflow-and-cheatsheet)
- `SOFTWARE\Microsoft\Windows Portable Devices\Devices` records portable (WPD) devices. RegRipper `bthport.pl` parses Bluetooth-connected devices. Volume Shadow Copies and RegBack can hold older hive state. — [Windows IR: correlate attached device to user](https://windowsir.blogspot.com/2013/07/howto-correlate-attached-device-to-user.html)
- Bluetooth link keys must persist between sessions, so the stack records paired devices in the registry. The BTHPORT key is `HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters`. — [Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/bluetooth/bluetooth-registry-entries); [Dr. Dobb's "Device Trails"](https://drdobbs.com/security/device-trails/189401600?pgno=3)
- Your Phone (now Phone Link): the PC keeps the linked phone's 25 most recent photos/screenshots, the last 30 days of SMS/MMS, and the contacts database (numbers, names, last-interaction time) in accessible SQLite. The Your Phone Analyzer (YPA), an Autopsy module, recovers deleted records. — [Domingues et al., IPLeiria](https://iconline.ipleiria.pt/bitstreams/12eb8c14-7510-4b31-bcf9-17441f7b1623/download); [core.ac.uk thesis](https://core.ac.uk/download/427638234.pdf)
- Your Phone files are under `%LocalAppData%\Packages\Microsoft.YourPhone_8wekyb3d8bbwe\LocalCache\...`, in several .db files: phone.db (messages/contacts/address tables), photos.db, and settings.db (Phone_apps table listing the phone's installed apps). Observed in 2019 Insider builds. — [Habr 470952](https://habr.com/en/articles/470952)
- ADB host keys `adbkey` and `adbkey.pub` are in `C:\Users\<user>\.android`. The matching public key sits on authorized phones at `/data/misc/adb/adb_keys`, which ALEAPP parses with `adb_hosts.py`. — [Practical Mobile Forensics (O'Reilly)](https://www.oreilly.com/library/view/practical-mobile-forensics/9781838647520/18675aa6-edf2-4220-9b15-511b207c5496.xhtml); [AOSP adb keystore doc](https://android.googlesource.com/platform/packages/modules/adb/+/fdbd8a5f/docs/dev/keystore.md); [RealityNet Android Forensics References](https://github.com/RealityNet/Android-Forensics-References)
- Samsung Smart Switch backups (for example "SmartSwitchbackup.bk") can be imported by forensic tools. Examiners should search the user's PC for OEM backup folders. — [MOBILedit manual](https://forensic.manuals.mobiledit.com/MM/samsung-smart-switch-backup); [Cursa Android evidence](https://cursa.app/en/page/android-evidence-backups-file-system-artifacts-and-app-data-considerations)

### Inferences
- A Device Container ID in WPDBUSENUM can be matched to entries in Enum\USB (VID_05AC = Apple), Windows Portable Devices and DeviceSetupManager events. Together these reconstruct an iPhone or Android connection timeline even when USBSTOR is empty.
- The Phone Link `settings.db` app list and its contacts tell an examiner which apps and accounts to request from the phone or the cloud.

### Gaps
- Unsourced (standard, verify): `SYSTEM\CurrentControlSet\Enum\USBSTOR` and `Enum\USB` (VID/PID, iSerial, Properties {83da6326…} 0064 first install / 0066 last arrival / 0067 last removal); `SYSTEM\MountedDevices`; `NTUSER\...\Explorer\MountPoints2`; `C:\Windows\INF\setupapi.dev.log` (first install time); DriverFrameworks-UserMode/Operational 2003/2100/2102 (disabled by default on Win10+); `BTHPORT\Parameters\Devices\<MAC>` (Name, LastSeen, LastConnected) and `\Keys`; Samsung Smart Switch PC default `%AppData%\Samsung\Smart Switch PC\` and legacy Kies `...\Samsung\Kies\`; Android File Transfer is macOS-only and legacy (Google deprecated it in 2024 in favor of the web-based Android file transfer).
- Current Phone Link schema (2023–2026), the iPhone support added in 2023 (limited messages/calls over Bluetooth), and the "Link to Windows" device-ID artifacts were not verified. Recent Phone Link research should be checked.
- No verified source for Windows Studio / Camera import (Photos app) artifacts.

## macOS artifacts

### Takeaway
On a Mac, `/var/db/lockdown` pairing records, MobileSync backups, Bluetooth pairing plists and unified logs are the main markers. mac_apt parses most of them. Several specifics (com.apple.iPod.plist, Continuity) could not be confirmed with a source in this session.

### Cited Findings
- `/var/db/lockdown` holds iOS pairing records on macOS and is access-restricted (root/SIP). — [ElcomSoft via Forensic Focus](https://www.forensicfocus.com/articles/forensic-implications-of-ios-lockdown-pairing-records/)
- mac_apt (Yogesh Khatri) processes full-disk Mac images or live systems. Its ios_apt component handles iOS images. — [mac_apt GitHub](https://github.com/Lazza/mac_apt)
- Most macOS plists have been binary since 10.2 and need conversion (plutil) or a parser. — [Belkasoft plist guide](https://belkasoft.com/plist-files-in-dfir)
- On the phone side, `com.apple.MobileBluetooth.devices.plist` and `com.apple.MobileBluetooth.ledevices.paired.db` list paired devices (such as Macs, cars and watches) with last-seen times. — [Cellebrite](https://cellebrite.com/en/how-to-use-ios-bluetooth-connections-to-solve-crimes-faster/)

### Inferences
- The same UDID appearing in the Mac's lockdown folder, a MobileSync backup and Messages/FaceTime device lists strengthens the attribution of an iPhone to the user.

### Gaps (all unsourced, standard practitioner knowledge, verify)
- `/Library/Preferences/com.apple.Bluetooth.plist` (DeviceCache, PairedDevices, LastSeen; on newer macOS some data has moved to bluetoothd databases).
- `~/Library/Preferences/com.apple.iPod.plist` (legacy: Devices dict with serial, IMEI, firmware, Use Count, Connected date).
- Unified logs (`log show --predicate 'process == "usbmuxd" OR subsystem == "com.apple.bluetooth"'`) for usbmuxd/AMPDevicesAgent/MobileDevice connection events. `~/Library/Messages/chat.db` with "Text Message Forwarding", plus `~/Library/Application Support/CallHistoryDB/` (calls relayed through the iPhone).
- Find My: `~/Library/Caches/com.apple.findmy.fmipcore/Items.data` and `Devices.data`, which are encrypted on macOS 14.4+ (a change noted by researchers).
- Apple ID device list: `~/Library/Preferences/MobileMeAccounts.plist` and the System Settings device list. Continuity/Handoff traces are in sharingd and rapportd logs and `~/Library/Application Support/com.apple.sharingd`.
- Image Capture/Photos import: `~/Pictures/Photos Library.photoslibrary/database/Photos.sqlite` (import session, source device). EXIF Make/Model on imported files.

## Account-based device linkage and photo imports

### Takeaway
Cloud accounts list every device signed in, and imported or synced photos carry EXIF camera/phone models. Both are strong pivots to devices that were never physically connected. Little primary-source material was retrieved in this session.

### Cited Findings
- The Your Phone/Phone Link photo cache (recent 25 photos/screenshots) puts the linked phone's images on the PC. — [IPLeiria paper](https://iconline.ipleiria.pt/bitstreams/12eb8c14-7510-4b31-bcf9-17441f7b1623/download)

### Inferences
- EXIF Make/Model/serial (the BodySerialNumber tag on cameras) in `Pictures\`, `DCIM` copies, OneDrive "Camera Roll", iCloud Photos (`%UserProfile%\Pictures\iCloud Photos`) and Google Photos/Takeout folders identifies the source devices.

### Gaps
- Unsourced: Google account device list (myaccount "Your devices", Takeout "Android Device Configuration Service" and Access Log Activity), Microsoft account devices (account.microsoft.com/devices), and Apple ID device list (appleid.apple.com, iCloud for Windows logs under `%LocalAppData%\Apple Inc\CloudKit` or similar). These are lawful-process and cloud-acquisition pivots, not verified here.

## Tools

### Takeaway
Registry Explorer/RECmd, RegRipper, USB Detective, Partition-4DiagnosticParser/USBDriveLog, Your Phone Analyzer, iLEAPP/ALEAPP and mac_apt cover the artifacts above.

### Cited Findings
- RegRipper `bthport.pl` parses Bluetooth devices. — [Windows IR](https://windowsir.blogspot.com/2013/07/howto-correlate-attached-device-to-user.html)
- Partition-4DiagnosticParser and USBDriveLog parse Event 1006. — [NCST](https://blog.ncst.com/usb-forensics-recover-more-volume-serial-numbers-with-the-windows-10-partition-diagnostic-event-log1678811064); [NSFOCUS](https://blog.nsfocus.net/win10usb/)
- YPA (an Autopsy module) parses Your Phone. — [core.ac.uk](https://core.ac.uk/download/427638234.pdf)
- mac_apt / ios_apt. — [GitHub](https://github.com/Lazza/mac_apt)
- ALEAPP `adb_hosts.py`. — [RealityNet](https://github.com/RealityNet/Android-Forensics-References)

### Gaps
- USB Detective (commercial, from the author of the 4n6 USB tools) and iLEAPP's iTunes-backup ingestion were not verified against vendor pages in this session.
