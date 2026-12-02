# macOS Cloud Storage / Account Forensic Artifacts (iCloud, Google Drive, OneDrive, Dropbox, Box, MEGA, pCloud, Sync.com)

Research limits: the session network blocked direct fetches of arxiv.org, magnetforensics.com and eclecticlight.co, so the findings below come from search-result snippets. The most promising primary source, an arXiv paper on cloud sync clients (arXiv 2510.21246, https://arxiv.org/html/2510.21246), came up in several searches but could not be read. Items marked "[practitioner knowledge, unverified here]" come from long-standing community knowledge (mac4n6, FOR518, mac_apt) and were not confirmed against a source in this session. The report writer should treat them as leads, not cited facts.

## Q1. Artifact paths: iCloud/CloudDocs, accounts, File Provider (~/Library/CloudStorage), and per-vendor databases

### Takeaway
Under Apple's File Provider model, every modern cloud client puts its sync root in ~/Library/CloudStorage. Each vendor keeps its own state (SQLite DBs, logs) under ~/Library/Application Support or ~/Library/Group Containers. iCloud Drive's core metadata is in ~/Library/Application Support/CloudDocs/session/db (client.db, server.db). Account identity is in Accounts4.sqlite and MobileMeAccounts.plist.

### Cited Findings
- **CloudDocs:** the `session/db` folder holds `client.db` and `server.db`, which record files uploaded to iCloud and the devices that can upload to iCloud. For exfiltration via iCloud Drive, check the `client_uploads` table in client.db. The source describes an iOS image but says the folder is "a pretty close copy" of the macOS variant. — [Magnet Forensics, Exploring the Files App in iOS](https://www.magnetforensics.com/blog/exploring-the-files-app-in-ios/)
- **Accounts4.sqlite:** from macOS 10.12 (Mail v10+), account data is stored in Accounts4.sqlite and the older Accounts.plist no longer exists. `com.apple.ids.service.com.apple.madrid.plist` holds related iMessage/IDS settings. — [HS Mittweida lab handout](https://moodle.hs-mittweida.de/mod/resource/view.php?id=54614)
- **iOS counterpart:** on iOS the Apple ID can be found in Accounts3.sqlite (parsed by iLEAPP). — [ogmini BelkaCTF 6 AAR](https://ogmini.github.io/2025/07/24/BelkaCTF-6-AAR-Part-1.html)
- **File Provider location:** all cloud-storage services must now store their files in ~/Library/CloudStorage. A migrating user can end up with two folders (the legacy one and the new one). — [TidBITS 2023](https://tidbits.com/2023/03/10/apples-file-provider-forces-mac-cloud-storage-changes/)
- **Adoption timeline:** iCloud Drive fully adopted File Provider in macOS Sonoma (2023), and most major services have migrated. Box, Google and Microsoft moved to File Provider earlier, while Dropbox was slower and older installs may still run a kernel extension. — [Eclectic Light, Explainer: File Provider and cloud services (May 2026)](https://eclecticlight.co/2026/05/09/explainer-file-provider-and-cloud-services/); [TidBITS](https://tidbits.com/2023/03/10/apples-file-provider-forces-mac-cloud-storage-changes/)
- **Google Drive for desktop (path):** the macOS data directory is ~/Library/Application Support/Google/DriveFS, with per-account folders such as `/Users/<user>/Library/Application Support/Google/DriveFS/<account_token>/lost_and_found` and a `Logs` folder. — [Google support](https://support.google.com/drive/answer/2565956?hl=en-GB); [Google Workspace: capture logs](https://knowledge.workspace.google.com/admin/drive/capture-google-drive-for-desktop-logs-for-support?authuser=1)
- **Google Drive for desktop (mode):** on macOS 12.1 and later, streaming uses Apple's File Provider. — [Google support 12178485](https://support.google.com/drive/answer/12178485)
- **Google Drive databases (Windows-documented):** `metadata_sqlite_db` holds metadata and parent/child relationships for every synced file and folder. `mirror_sqlite.db` appears when Mirror mode is enabled. `root_preference_sqlite.db` records which directories are synced. — [Ann Bransom, Medium](https://medium.com/@annbransom/hunting-for-file-deletion-artifacts-in-google-file-stream-data-7f24a6cca06b); [Security Blue Team](https://securityblue.team/blog/posts/cloud-surfing-google-drive-forensics)
- **Legacy Google client (LEGACY):** the old Backup and Sync / Google Drive app kept snapshot.db and sync_config.db under ~/Library/Application Support/Google/Drive. — [forensic-artifacts cloud_services.yaml](https://sources.debian.org/src/forensic-artifacts/20230928-1/data/cloud_services.yaml)
- **OneDrive (paths):** the sync root is ~/Library/CloudStorage/OneDrive-Personal (or OneDrive-<Org>). A cache/data copy also lives at ~/Library/Group Containers/UBF8T346G9.OneDriveStandaloneSuite/OneDrive.noindex/OneDrive. Older installs used `UBF8T346G9.OneDriveSyncClientSuite`. — [Apple Discussions 254629823](https://discussions.apple.com/thread/254629823); [Apple Discussions 254732867](https://discussions.apple.com/thread/254732867)
- **OneDrive (behavior):** macOS caches copies of synced files in this Group Containers folder when OneDrive uses File Provider. — [WPS](https://www.wps.com/office-quick-solution/document-file-issues/how-to-fix-onedrive-using-excessive-space-in-mac-group-containers-folder/)
- **Dropbox (legacy layout):** forensic-artifacts lists Darwin/Linux Dropbox DBs under `~/.dropbox/*.db*`. sync_history.db holds file names, actions, direction and Unix timestamps; Plaso documents its `sync_history` table, with the Linux path `$HOME/.dropbox/instance1/sync_history.db`. `.dbx` files are encrypted, and config.dbx holds the account email, host_id and local path. On Windows, decryption relies on DPAPI; nothing found for macOS (Keychain). — [forensic-artifacts](https://sources.debian.org/src/forensic-artifacts/20230928-1/data/cloud_services.yaml); [Plaso dropbox parser](https://plaso.readthedocs.io/en/latest/_modules/plaso/parsers/sqlite_plugins/dropbox.html); [Belkasoft](https://belkasoft.com/investigating_dropbox_desktop_app); [forensics.wiki Dropbox](https://forensics.wiki/dropbox/)
- **Box Drive (product behavior):** Box Drive replaces Box Sync. On upgrade it removes Box Sync and keeps unsynced files in a folder named "Archived – Box Sync" (a legacy remnant). It caches opened files, up to 50% of free space or 25 GB at most. It can run in "kernel-based or FPE mode". — [Box support 360043697354](https://support.box.com/hc/en-us/articles/360043697354); [UCSF Box Drive](https://it.ucsf.edu/how-to/box-drive); [Illinois](https://go.illinois.edu/box-community-drive-basics)

### Inferences
- [practitioner knowledge, unverified here] iCloud account and service artifacts:
  - ~/Library/Preferences/MobileMeAccounts.plist holds the Apple ID email, DSID and enabled services.
  - ~/Library/Accounts/Accounts4.sqlite (ZACCOUNT, ZACCOUNTTYPE) lists iCloud, Google and Exchange accounts with usernames.
  - ~/Library/Mobile Documents/ is the iCloud Drive and app-container root, with com~apple~CloudDocs = iCloud Drive.
  - ~/Library/Application Support/CloudDocs/session/db/{client.db, server.db}: client.db has tables such as client_items and client_uploads; server.db has server_items and devices/sharing info.
  - ~/Library/Containers/com.apple.bird and ~/Library/Caches/com.apple.bird are legacy-era bird daemon caches.
  - ~/Library/Application Support/FileProvider/ holds per-provider File Provider databases.
- [practitioner knowledge, unverified here] Other iCloud services:
  - iCloud Photos: ~/Pictures/Photos Library.photoslibrary/database/Photos.sqlite, where cloud-related columns (ZCLOUDASSETGUID, ZCLOUDLOCALSTATE) separate local originals from cloud-only items.
  - Messages in iCloud: ~/Library/Messages/chat.db, with ck_sync_state / ck_record_id columns.
  - iCloud Keychain: ~/Library/Keychains/<UUID>/keychain-2.db. This is the encrypted local item store and needs the user's credentials.
- [practitioner knowledge, unverified here] Vendor data locations:
  - OneDrive: SyncEngine state and logs under ~/Library/Containers/com.microsoft.OneDrive-mac/Data/Library/Application Support/OneDrive and ~/Library/Logs/OneDrive. On Windows, SyncEngineDatabase.db and settings/<UserCid>.dat hold equivalent data (see SANS UserCid.dat research below).
  - Dropbox (modern): ~/.dropbox/instance1/ and ~/Library/Application Support/Dropbox. Newer clients have nucleus.sqlite3 and related databases, not confirmed by any source found here.
  - Box: ~/Library/Application Support/Box/Box (sync/streem SQLite DBs and logs).
  - MEGA: ~/Library/Application Support/Mega Limited/MEGAsync (megasync.cfg, MEGAsync.log).
  - pCloud: ~/.pcloud (data.db).
  - Sync.com: ~/Library/Application Support/Sync (or Sync.com).
  - All of these need validation on a test image.

### Gaps
- No readable source in this session confirmed current macOS schemas for client.db/server.db, the OneDrive Mac SyncEngine DB, Dropbox nucleus.sqlite3/aggregation.dbx, Box Drive's DB names, or any MEGA, pCloud or Sync.com macOS artifacts. The Box searches returned only support pages.
- MobileMeAccounts.plist contents were not confirmed by any retrieved source.
- arXiv 2510.21246 was likely the best single source but could not be retrieved, because arxiv.org is blocked in this session.

## Q2. Which artifacts identify Apple ID or emails, other synced Macs, evicted (cloud-only) files, and deleted files

### Takeaway
Identity comes from account stores and vendor configs. Other devices come from CloudDocs server.db and vendor device tables. Cloud-only files appear as File Provider "dataless" placeholders that have DB entries but no local content. Deletions show up in sync histories, lost_and_found, and the gap between DB state and the file system.

### Cited Findings
- **iCloud devices and uploads:** client.db and server.db record uploaded files and the devices that can upload to iCloud. — [Magnet](https://www.magnetforensics.com/blog/exploring-the-files-app-in-ios/)
- **Dropbox identity:** the Dropbox config DB holds the account email, host_id and local path. — [forensics.wiki](https://forensics.wiki/dropbox/)
- **Dropbox activity:** sync_history records actions and direction (upload/download), which is useful for evidence of deletion and exfiltration. — [Belkasoft](https://belkasoft.com/investigating_dropbox_desktop_app)
- **Google Drive:** metadata_sqlite_db holds metadata for every synced item, which includes cloud-only items. One write-up uses it to hunt for file deletion artifacts. — [Ann Bransom](https://medium.com/@annbransom/hunting-for-file-deletion-artifacts-in-google-file-stream-data-7f24a6cca06b)
- **Google Drive devices:** mirror_sqlite.db records devices that connected while Drive was running. — [Security Blue Team](https://securityblue.team/blog/posts/cloud-surfing-google-drive-forensics)
- **DriveFS Sleuth:** an open-source tool that reconstructs the Drive file tree, including cloud-only items, from DriveFS artifacts. Its documentation is Windows-oriented. — [GitHub DriveFS-Sleuth](https://github.com/AmgdGocha/DriveFS-Sleuth); [Help Net Security](https://www.helpnetsecurity.com/2024/01/04/drivefs-sleuth-investigating-google-drive-file-stream/)
- **Placeholders:** under File Provider the provider manages local placeholders and downloads the data for them on demand. A file's presence on disk therefore reflects sync state, not whether it ever existed locally. — [Eclectic Light](https://eclecticlight.co/2026/05/09/explainer-file-provider-and-cloud-services/)
- **OneDrive folder tree:** SANS research shows the OneDrive folder structure, including cloud-only items, can be rebuilt from <UserCid>.dat with OneDriveExplorer. This is the Windows client. — [SANS](https://www.sans.org/blog/recreating-onedrive-s-folder-structure-from-usercid-dat)
- **Messages in iCloud:** messages synced this way go to a special iCloud container that is not part of the device's iCloud backup. Biome SEGB streams (AppIntents, UserActivity) can hold the contents of sent and received messages, and deleted messages have been recovered from Biome. — [Magnet, The Meaning of Messages](https://www.magnetforensics.com/blog/the-meaning-of-messages/)

### Inferences
- [practitioner knowledge, unverified here] On APFS, evicted iCloud and File Provider files carry the SF_DATALESS flag (visible with `ls -lO` as "dataless") and use 0 allocated blocks. Listing dataless files across ~/Library/Mobile Documents and ~/Library/CloudStorage enumerates cloud-only content whose names and metadata exist locally.
- [practitioner knowledge, unverified here] The iCloud Drive "Recently Deleted" items sit in ~/Library/Mobile Documents/com~apple~CloudDocs/.Trash. Deleted items may also persist as rows in server.db or client.db, or in WAL files.
- Remnants from legacy migrations can preserve older data:
  - duplicate pre-File-Provider sync folders in the home directory, per [TidBITS](https://tidbits.com/2023/03/10/apples-file-provider-forces-mac-cloud-storage-changes/)
  - "Archived – Box Sync", per [Box](https://support.box.com/hc/en-us/articles/360043697354)

### Gaps
- No retrieved source documents the exact columns in server.db that name other Macs, or the device table names.
- No macOS source on Dropbox .dbx decryption via the Keychain.

## Q3. Unified logs, FSEvents, KnowledgeC/Biome, Spotlight; access limits (APFS/FileVault, TCC, SIP) on Sonoma/Sequoia/Tahoe

### Takeaway
Log and usage databases corroborate cloud activity: unified logs (/var/db/diagnostics), FSEvents, KnowledgeC and Biome all record it. But the logs are short-lived and TCC-protected, so collect them early and with Full Disk Access. iCloud-specific TCC services also exist.

### Cited Findings
- **Core artefacts:** unified log, FSEvents, TCC, KnowledgeC and Biome are core macOS artefacts. Collect a .logarchive early, because high-volume entries can be purged within days. — [NHIMG macOS forensics guide](https://nhimg.org/macos-forensics-guide)
- **Log location:** the unified log is stored at /var/db/diagnostics/. — [Magnet, 7 essential artifacts](https://www.magnetforensics.com/blog/essential-artifacts-for-macos-forensics/)
- **iCloud TCC services:** iCloud access is gated by kTCCServiceUbiquity and kTCCServiceLiverpool. On Tahoe a denied app no longer appears under Files and Folders, a regression from Sequoia. — [Apple Developer Forums 827374](https://developer.apple.com/forums/thread/827374)
- **TCC scope:** Sequoia has an extensive list of TCC-restricted folders. — [Eclectic Light, Feb 2025](https://eclecticlight.co/2025/02/24/gaining-access-to-privacy-protected-folders/)
- **Full Disk Access:** TCC/FDA controls whether a tool can read protected data. — [ThreatDown](https://support.threatdown.com/hc/en-us/articles/15240796292627)
- **Acquisition guidance:** SWGDE best practices for macOS acquisition recommend also collecting metadata, encryption keys, logs and schema info. — [SWGDE 23-F-005](https://www.swgde.org/documents/published-complete-listing/23-f-005-swgde-best-practices-apple-macos-forensic-acquisition/)
- **Server-side access:** a DFRWS 2025 paper notes that Apple API and web access covers only data Apple's own apps routinely sync, such as Photos and Calendar. This is relevant to what cloud-only data can be obtained server-side. — [DFRWS 2025 "From sync to seizure"](https://dfrws.org/wp-content/uploads/2025/10/From-sync-to-seizure-A-binary-instrumentatio_2025_Forensic-Science-Internat.pdf)
- **Google Drive logs:** Drive for desktop keeps text logs in DriveFS/Logs. — [Google Workspace](https://knowledge.workspace.google.com/admin/drive/capture-google-drive-for-desktop-logs-for-support?authuser=1)

### Inferences
- [practitioner knowledge, unverified here] Useful unified log subsystems and processes: bird, cloudd, fileproviderd, com.apple.clouddocs, cloudphotod/photoanalysisd, and imagent/IMDPersistenceAgent for Messages sync. Example query: `log show --predicate 'process == "bird" OR subsystem == "com.apple.FileProvider"'`. Apple's `brctl log` / `brctl dump` work on a live system only.
- [practitioner knowledge, unverified here] FSEvents (/System/Volumes/Data/.fseventsd) records create, rename and delete events under Mobile Documents and CloudStorage paths.
- [practitioner knowledge, unverified here] KnowledgeC.db is deprecated in favor of Biome on Ventura and later. Biome streams sit in ~/Library/Biome and /private/var/db/biome.
- [practitioner knowledge, unverified here] Spotlight's store (.Spotlight-V100) can hold metadata for files that have since been evicted. Many vendors mark their caches `.noindex` to exclude them; OneDrive.noindex is one example, per [Apple Discussions](https://discussions.apple.com/thread/254629823).
- Apple Silicon and T2 Macs encrypt the data volume by default. Without FileVault credentials or a live acquisition, an image is practically unreadable. SIP and TCC also block live collection without Full Disk Access. This is general knowledge, not sourced here.

### Gaps
- No retrieved source documented Tahoe (macOS 26)-specific changes to CloudDocs or File Provider storage.
- No source covered specific Biome stream names for cloud apps.

## Q4. Tools that parse these artifacts

### Takeaway
mac_apt, APOLLO, Plaso, DriveFS Sleuth and commercial suites (AXIOM, Cellebrite, Belkasoft) cover parts of this landscape. Coverage of modern macOS File Provider vendor databases is thin and often Windows-centric, so manual SQLite review is still needed.

### Cited Findings
- **mac_apt:** an open-source macOS artifact parsing framework. — [GitHub Lazza/mac_apt](https://github.com/Lazza/mac_apt)
- **mac4n6 artifact list:** the mac4n6 group maintains a macOS/iOS artifact-location collection. — [mac4n6 GitHub listing](https://awesome.ecosyste.ms/projects/github.com%2Fpstirparo%2Fmac4n6)
- **Plaso:** has a Dropbox sync_history SQLite parser. — [Plaso docs](https://plaso.readthedocs.io/en/latest/_modules/plaso/parsers/sqlite_plugins/dropbox.html)
- **DriveFS Sleuth:** covers Google Drive for desktop artifacts. — [GitHub](https://github.com/AmgdGocha/DriveFS-Sleuth)
- **OneDriveExplorer:** parses <UserCid>.dat (Windows OneDrive). — [SANS](https://www.sans.org/blog/recreating-onedrive-s-folder-structure-from-usercid-dat)
- **AXIOM:** AXIOM and other tools parse Dropbox.sqlite (iOS). — [Magnet](https://www.magnetforensics.com/blog/exploring-the-files-app-in-ios/)
- **Belkasoft:** documents Dropbox desktop investigation and decryption. — [Belkasoft](https://belkasoft.com/investigating_dropbox_desktop_app); [Belkasoft decrypting Dropbox](https://belkasoft.com/bec/en/decrypting_dropbox.asp)
- **Binalyze AIR:** collects Google Drive and Dropbox databases on Windows. — [Binalyze KB](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/dropbox-databases)

### Inferences
- [practitioner knowledge, unverified here] APOLLO (Sarah Edwards) runs SQL modules against KnowledgeC and other pattern-of-life DBs.
- [practitioner knowledge, unverified here] mac_apt has plugins for iCloud (MobileMe/accounts), Spotlight, FSEvents, Unified Logs and Messages.
- [practitioner knowledge, unverified here] Cellebrite Inspector (formerly BlackLight/Digital Collector) and AXIOM parse Mac cloud artifacts.

### Gaps
- Current (2026) per-tool support matrices for macOS cloud vendor DBs were not found.
