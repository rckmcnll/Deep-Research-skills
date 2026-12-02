# Open-source tools for cloud-storage and connected-device artifacts on PC/Mac

Method note: The GitHub REST API was blocked in this session. Maintenance status was checked by shallow-cloning each repository on 2026-12-02 and reading the date of the HEAD commit (`git log -1`). License was checked by reading the LICENSE file in each repo. Artifact coverage was checked by listing the file names in each repo tree. Release tags and versions were NOT checked, because the API was unavailable. The dates below are last-commit dates, not release dates. WebSearch/WebFetch were not used, so the descriptions of tool purpose come from file names and general knowledge, and they are marked as inferences where they are not shown by a file name.

## Frameworks and collectors

### Takeaway
Most of the big frameworks are under active development, with commits in November or December 2026: Velociraptor, Plaso, Dissect, Hayabusa, Chainsaw, mac_apt, macos-UnifiedLogs, KapeFiles, iLEAPP and ALEAPP. Coverage of cloud storage is uneven. KapeFiles, UAC and iLEAPP have the most cloud-specific targets. Plaso and Dissect focus on USB, MountPoints and shellbags. APOLLO (last commit 2020) and Aftermath (last commit 2025-09) are stale.

### Cited Findings
- **Velociraptor**: AGPL-3.0 (LICENSE file). Language is Go. It is a full framework: collector, parser and hunting. Windows and macOS. Last commit 2026-12-03 (UTC). Its built-in artifact definitions include MegaSync.yaml, Shellbags.yaml and MountPoints2.yaml. The docs repo also lists windows.applications.megasync, windows.forensics.shellbags, windows.registry.mountpoints2, USBPlugIn and USBYara. No OneDrive, Dropbox or Google Drive definition appeared in the core tree; such artifacts may exist in the community Artifact Exchange, which was not verified. The docs content is licensed CC BY-NC-SA 4.0. — [GitHub](https://github.com/Velocidex/velociraptor); [docs](https://github.com/Velocidex/velociraptor-docs)
- **Plaso/log2timeline**: Apache-2.0. Python. A parser and timeline framework for Windows and macOS images. Last commit 2026-11-25. Its parsers include onedrive.py (OneDrive logs), sqlite_plugins/dropbox.py, winreg_plugins/usb.py, usbstor.py and mountpoints.py, plist_plugins/ios_mobilebackup.py and text_plugins/ios_lockdownd.py. — [GitHub](https://github.com/log2timeline/plaso)
- **Dissect (dissect.target, Fox-IT)**: AGPL-3.0. Python. A full framework that works directly on images or live systems, for Windows and macOS. Last commit 2026-12-01. Its plugins include os/windows/regf/usb.py, shellbags.py and mru.py. No dedicated OneDrive, Dropbox or Drive plugin was found in the tree. — [GitHub](https://github.com/fox-it/dissect.target)
- **KapeFiles**: MIT license for the target and module definitions. KAPE itself is free but closed-source. The definitions are YAML for Windows. Last commit 2026-11-14. Targets include CloudStorage_All, CloudStorage_Metadata, OneDrive_Metadata, OneDrive_UserFiles, Dropbox_Metadata, Dropbox_UserFiles, GoogleDrive_Metadata, GoogleDriveBackupSync_UserFiles, Megasync, pCloudDatabase, Syncthing, WindowsYourPhone (Phone Link), iTunesBackup, USBDevicesLogs and USBDetective. Modules include OneDriveExplorer, iTunesBackupReader and NirSoft USBDeview/USBDriveLog. — [GitHub](https://github.com/EricZimmerman/KapeFiles)
- **UAC (Unix-like Artifacts Collector)**: Apache-2.0. Written in shell. A collector for macOS, Linux and BSD. Last commit 2026-09-09. Its artifact YAMLs include box.yaml, dropbox.yaml, google_drive.yaml, icloud.yaml, itunes_backup.yaml, lsusb.yaml, usbconfig.yaml and usbdevs.yaml. — [GitHub](https://github.com/tclahr/uac)
- **Aftermath (Jamf)**: MIT. Swift. A macOS collector and analyzer. Last commit 2025-09-24, so it was inactive for more than 14 months as of 2026-12. — [GitHub](https://github.com/jamf/aftermath)
- **mac_apt**: MIT. Python. A parsing framework for macOS images. Last commit 2026-11-09. Its plugins include iCloud.py, iDevice_backups.py, iDeviceInfo.py (paired iOS devices), inetaccounts.py (internet accounts), bluetooth.py, fsevents.py, quarantine.py, unifiedlogexport.py and spotlight.py. — [GitHub](https://github.com/ydkhatri/mac_apt)
- **APOLLO**: custom license, copyright Sarah Edwards. Python. Uses SQL query modules for macOS and iOS. Last commit 2020-12-03, so it is unmaintained. — [GitHub](https://github.com/mac4n6/APOLLO)
- **macos-UnifiedLogs (Mandiant)**: Apache-2.0. Rust library for parsing macOS Unified Logs (tracev3). Last commit 2026-11-20. — [GitHub](https://github.com/mandiant/macos-UnifiedLogs)
- **UnifiedLogReader (Khatri)**: MIT. Python. Last commit 2025-07-25. — [GitHub](https://github.com/ydkhatri/UnifiedLogReader)
- **Hayabusa**: AGPL-3.0. Rust. Detects threats in Windows EVTX logs. Last commit 2026-12-02. No cloud- or USB-specific file names were found in the repo. Its rules come from the separate hayabusa-rules and Sigma repos, which were not checked. — [GitHub](https://github.com/Yamato-Security/hayabusa)
- **Chainsaw (WithSecure)**: Rust. Last commit 2026-11-29. No LICENSE file was found at the repo root; its license is believed to be GPL-3.0, but this was not verified. The tree contains a megasync_mft.yml rule. — [GitHub](https://github.com/WithSecureLabs/chainsaw)
- **Autopsy**: Apache-2.0. Java. A full GUI framework. Last commit 2026-05-04. The tree includes "Cloud Storage.xml" (an interesting-files set), ShellBagParser.java, UsbDeviceIdMapper.java and the autopsyusb.pl RegRipper plugin. — [GitHub](https://github.com/sleuthkit/autopsy)
- **dfir-toolkit (dfir-dd)**: GPL-3.0. Rust. Windows registry, EVTX and timeline tools. Last commit 2025-07-21. — [GitHub](https://github.com/dfir-dd/dfir-toolkit)

### Inferences
- For Windows cloud storage, KapeFiles plus OneDriveExplorer and DriveFS Sleuth is the best-maintained open combination. On macOS, UAC and mac_apt cover the iCloud, Dropbox, Box and Google Drive paths.
- The Velociraptor core has thin coverage of cloud sync clients other than MEGA. It relies on community artifacts for the rest.

### Gaps
- The Velociraptor Artifact Exchange, the hayabusa-rules repo and Sigma were not inspected for OneDrive, Dropbox or USB rules.
- Release versions and dates were not retrieved, only last-commit dates.

## Specific parsers

### Takeaway
There are maintained, dedicated OSS parsers for OneDrive (OneDriveExplorer), Google Drive DriveFS (DriveFS Sleuth), Chromium/LevelDB (ccl_chromium_reader, Hindsight), iOS backups (iphone_backup_decrypt, libimobiledevice) and the Windows registry (RegRipper). The DPAPI and Dropbox-decryption tools are mostly stale. The old Windows USB parser (usbdeviceforensics) is abandoned.

### Cited Findings
- **OneDriveExplorer (Brian Maloney / Beercow)**: MIT. Python. A parser for Windows OneDrive: the settings .dat files, the SyncEngine SQLite databases and the ODL logs. Last commit 2026-09-14. The repo has Docs, Images and a OneDriveExplorer folder. A KAPE module and target exist for it in KapeFiles. — [GitHub](https://github.com/Beercow/OneDriveExplorer)
- **DriveFS Sleuth**: EPL-2.0. Python. A parser for Google Drive for desktop (DriveFS) metadata_sqlite_db and mirror DBs, mainly on Windows. Last commit 2026-11-06. — [GitHub](https://github.com/AmgdGocha/DriveFS-Sleuth)
- **dbx-keygen-windows (Nicolas Ruff / newsoft)**: last commit 2012-11-12. It derives the Dropbox SQLite encryption key on Windows and is abandoned. The repo `newsoft/dbdec` could not be cloned and may not exist under that name. — [GitHub](https://github.com/newsoft/dbx-keygen-windows)
- **dpapick3**: the mis-team fork, GPL-3.0, Python. Last commit 2022-05-25, so it is stale. `jordanbtucker/dpapick3` could not be cloned. — [GitHub](https://github.com/mis-team/dpapick3)
- **SharpDPAPI (GhostPack)**: BSD-3-Clause. C#. Last commit 2024-06-27. It is a live-system and offensive DPAPI tool rather than an image parser. — [GitHub](https://github.com/GhostPack/SharpDPAPI)
- **RegRipper 3.0**: MIT-style permissive license. Perl. A Windows registry parser. Last commit 2026-05-27. Its plugins include onedrive.pl, onedrive_tln.pl, usb.pl, usbdevices.pl, usbstor.pl, shellbags.pl and backuprestore.pl. — [GitHub](https://github.com/keydet89/RegRipper3.0)
- **Registry Explorer and the other EZ Tools** are free but closed-source; the KapeFiles repo, which is MIT, only references them. — [KapeFiles](https://github.com/EricZimmerman/KapeFiles)
- **usbdeviceforensics (woanware)**: no license file. Last commit 2019-08-14, so it is abandoned. — [GitHub](https://github.com/woanware/usbdeviceforensics)
- **iLEAPP**: MIT. Python. Parses iOS extractions. Last commit 2026-12-02. Its modules include googleDrive.py, oneDrive.py, box.py, mega.py, megaCloud.py, dubox.py, icloudMeta.py, icloudPhotoMeta.py, cloudkit_cache.py, iTunesBackupInfo.py, mobileBackupplist.py, lockdownEvents.py and lockdownPairRecords.py. — [GitHub](https://github.com/abrignoni/iLEAPP)
- **ALEAPP and RLEAPP**: MIT. Python. ALEAPP parses Android extractions. RLEAPP parses returns from cloud and service providers, e.g. Google Takeout and iCloud returns (inferred from the project's purpose, not checked). Both had a last commit on 2026-12-02. — [ALEAPP](https://github.com/abrignoni/ALEAPP); [RLEAPP](https://github.com/abrignoni/RLEAPP)
- **iphone_backup_decrypt (jsharkey13)**: MIT. Python. Decrypts encrypted iTunes/Finder backups found on a PC or Mac. Last commit 2026-11-29. The repo name `jsharp6/...` in the brief is wrong; the correct owner is jsharkey13. — [GitHub](https://github.com/jsharkey13/iphone_backup_decrypt)
- **libimobiledevice**: LGPL-2.1 for the library (the COPYING file in the repo is GPL-2.0, which covers the tools). Written in C. Communicates with live iOS devices and handles pairing records. Last commit 2026-11-25. — [GitHub](https://github.com/libimobiledevice/libimobiledevice)
- **MVT (Mobile Verification Toolkit)**: MVT License 1.1. Python. Works on iOS backups. Last commit 2026-11-25. — [GitHub](https://github.com/mvt-project/mvt)
- **Hindsight**: Apache-2.0. Python. Parses Chrome and Chromium history. Last commit 2026-12-01. Unfurl, by the same author and also Apache-2.0, parses URLs; last commit 2026-11-24. — [Hindsight](https://github.com/obsidianforensics/hindsight); [Unfurl](https://github.com/obsidianforensics/unfurl)
- **ccl_chromium_reader (CCL)**: MIT-style license. Python. Reads Chromium LevelDB, IndexedDB, Local Storage and the cache, which also covers Electron apps such as Teams and Slack. Last commit 2026-11-27. — [GitHub](https://github.com/cclgroupltd/ccl_chromium_reader)
- **WindowsTimeline (kacos2000)**: custom copyright license. PowerShell. Parses ActivitiesCache.db, including cross-device and phone entries. Last commit 2023-02-17. — [GitHub](https://github.com/kacos2000/WindowsTimeline)
- **MacForensics (Khatri)**: MIT-family. Last commit 2024-08-05. — [GitHub](https://github.com/ydkhatri/MacForensics)

### Inferences
- Decrypting Dropbox's encrypted filecache/config DBs has no maintained OSS tool. The available options (dbx-keygen-windows, dpapick3) date from 2012 to 2022.
- For Phone Link (Your Phone), KapeFiles has a collection target, but no dedicated maintained OSS parser was found.

### Gaps
- Partition/Diagnostic event-log parsers (e.g. Partition-4DiagnosticParser), a Phone Link parser, Box Drive/MEGA/iCloud-for-Windows parsers, and a maintained dpapick3 fork could not be located; their repos failed to clone under the guessed names, and no web search was done.
- The Hayabusa/Sigma rules for USB-related event IDs (e.g. the Partition/Diagnostic event log, DriverFrameworks) were not checked.

## Gaps where no OSS tool exists (preliminary)

### Takeaway
No maintained open-source parser was found for the following. All of these are limited by method: only GitHub repo names were probed and no web search was done.

### Cited Findings
- Dropbox database decryption on modern Windows and macOS. The newest tool found is from 2022. — [dpapick3](https://github.com/mis-team/dpapick3); [dbx-keygen-windows](https://github.com/newsoft/dbx-keygen-windows)
- Box Drive, MEGA and iCloud for Windows: collection only, through KapeFiles targets and the Velociraptor MegaSync artifact. No dedicated parser was found. — [KapeFiles](https://github.com/EricZimmerman/KapeFiles); [Velociraptor](https://github.com/Velocidex/velociraptor)

### Inferences
- Windows USB history is covered by framework modules (RegRipper, Plaso, Dissect, Autopsy). No maintained standalone OSS tool equivalent to USB Detective (commercial) was found.

### Gaps
- The search was not exhaustive. A web search would be needed to confirm these gaps.
