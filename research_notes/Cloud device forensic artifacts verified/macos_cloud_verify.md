# macOS Cloud and Account Forensic Artifacts: Verification Pass (Dec 2026)

Access note: the task said these hosts were reachable, but in this session arxiv.org, www.magnetforensics.com and eclecticlight.co all failed DNS resolution (ENOTFOUND, outside the session's allowed network domains). No full pages could be read from them. The findings below come from search-engine snippets only and are weaker than direct reads. sans.org, forensics.wiki and belkasoft.com were not tried after the other three failures. To fetch these sites, the session's network allowlist has to include them.

## Account artifacts (MobileMeAccounts.plist, Accounts4.sqlite, Keychain), and the key correction on arXiv 2510.21246

### Takeaway
MobileMeAccounts.plist exists and holds an `Accounts` array with an `AccountID` key, but Jamf admins report it can be missing on newer macOS even when the user is signed in. Do not rely on it alone. DSID and Services keys inside it are still unverified. **Correction:** arXiv 2510.21246 is a paper on self-hosted Nextcloud, not on macOS commercial sync clients. It should not be cited for iCloud, OneDrive or Dropbox Mac artifacts.

### Cited Findings
- Admin scripts read the Apple ID with PlistBuddy from `Accounts:0:AccountID` in ~/Library/Preferences/MobileMeAccounts.plist. Users report the file may be absent on newer macOS even when signed in; the poster had signed in under Ventura. — [Jamf Community](https://community.jamf.com/general-discussions-2/icloud-account-info-from-extension-attribute-34668)
- DSID is Apple's numeric identifier for an Apple ID account. The source wiki is no longer maintained. — [The iPhone Wiki: DSID](https://www.theiphonewiki.com/wiki/DSID)
- arXiv 2510.21246, "What's Next, Cloud? A Forensic Framework for Analyzing Self-Hosted Cloud Storage Solutions" (Külper, Hilgert, Breitinger, Lambertz; v1 24 Oct 2025, v2 29 Oct 2025), analyzes the Nextcloud client and server. No macOS-specific content showed up in the snippets. — [arXiv abs](https://arxiv.org/abs/2510.21246v1); [Emergent Mind summary](https://www.emergentmind.com/papers/2510.21246)
- Accounts4.sqlite: no new source found. Keep the earlier citation (HS Mittweida handout) and treat the ZACCOUNT/ZACCOUNTTYPE table names as unverified.
- Keychain: no new source found. The ~/Library/Keychains/<UUID>/keychain-2.db path is still unverified.

## iCloud Drive: CloudDocs DBs, dataless files, unified logs, Tahoe changes

### Takeaway
SF_DATALESS is confirmed as the st_flags bit for evicted files. Since Sonoma, iCloud Drive evicts files to dataless form: metadata and xattrs stay local, data extents are removed. Tahoe (26.x) introduced a File Provider "v3" backend, according to developer reports, and only a few xattrs sync reliably. The server.db and client.db device tables and the bird/cloudd log subsystems could **not** be verified.

### Cited Findings
- **The flag:** evicted iCloud files are detected by testing `SF_DATALESS` in `st_flags` via stat, lstat or getattrlist. One Rust implementation uses the value 0x40000000. Reading the flag does not trigger a download. — [Eclectic Light, Dataless files arrive (2023-10-29)](https://eclecticlight.co/2023/10/29/last-week-on-my-mac-dataless-files-arrive/); [lean-ctx cloud_files.rs](https://docs.rs/lean-ctx/3.7.5/src/lean_ctx/core/cloud_files.rs.html)
- **What a dataless file looks like:** ls lists it and stat() returns valid metadata, so it is indistinguishable from a normal file unless the examiner checks SF_DATALESS. — [arXiv 2602.19433](https://arxiv.org/html/2602.19433v3)
- **Sonoma change:** Sonoma "changed iCloud Drive radically" by moving it onto File Provider with dataless eviction. — [Eclectic Light 2023-10-25](https://eclecticlight.co/2023/10/25/macos-sonoma-has-changed-icloud-drive-radically/); [mjtsai](https://mjtsai.com/blog/?p=40958)
- **Display, unconfirmed:** no source confirmed that `ls -lO` prints "dataless". Test `stat -f %Sf` or `ls -lO` on a test Mac.
- **Tahoe xattr sync:** in macOS 26.4.1, only Finder Tags, com.apple.lastuseddate#PS and com.apple.quarantine xattrs synced reliably over iCloud Drive. Spotlight indexes are not synced; files are indexed locally once downloaded. — [Eclectic Light 2026-05-17](https://eclecticlight.co/2026/05/17/last-week-on-my-mac-syncing-metadata-in-icloud-drive/); [What gets synced in iCloud Drive? 2026-05-12](https://eclecticlight.co/2026/05/12/what-gets-synced-in-icloud-drive/)
- **Tahoe backend:** a developer report says macOS 26.1 uses a "FileProvider v3" backend that blocks Open/Save panels while it enumerates the iCloud Drive root. Apple has not confirmed this. — [Apple Developer Forums 806709](https://developer.apple.com/forums/thread/806709)
- **Tahoe Terminal visibility:** after upgrading to Tahoe, users report iCloud Drive folders not visible from Terminal, and 26.2 changed the iCloud Drive settings. — [Apple Discussions 256170406](https://discussions.apple.com/thread/256170406); [Apple Discussions 256212969](https://discussions-cn-prz.apple.com/thread/256212969)
- **CloudDocs DBs:** the client.db/server.db device tables and columns remain unverified. The only source is the earlier Magnet snippet, which is iOS-focused and mentions client_uploads. Magnet was unreachable in this session.
- **Unified logs:** no source verified bird/cloudd/fileproviderd subsystem names.

## Photos.sqlite and chat.db cloud columns; third-party clients (OneDrive, Dropbox, Box, MEGA, pCloud, Sync.com)

### Takeaway
None of the specific columns or databases could be confirmed in this pass: ZCLOUDASSETGUID, ck_sync_state, OneDrive's SyncEngineDatabase.db on Mac, nucleus.sqlite3, and the Box/MEGA/pCloud/Sync.com paths. OneDrive's Group Containers path is confirmed, with two identifier variants.

### Cited Findings
- **OneDrive data path:** OneDrive Mac data lives at ~/Library/Group Containers/UBF8T346G9.OneDriveSyncClientSuite/OneDrive.noindex/OneDrive. Other user reports give the `UBF8T346G9.OneDriveStandaloneSuite` identifier instead. Microsoft support answers describe the folder as holding cached copies and "necessary synchronization metadata for the macOS File Provider framework". — [Apple Discussions 254732867](https://discussions.apple.com/thread/254732867); [Apple Discussions 254629823](https://discussions.apple.com/thread/254629823); [Microsoft Q&A](https://learn.microsoft.com/en-us/answers/questions/5346324/onedrive-takes-massive-storage-in-system-data-on-m)
- **OneDrive reset path:** a community answer suggests resetting the sync database via ~/Library/Containers/com.microsoft.OneDrive-mac. This is user advice, not a Microsoft specification. — [Microsoft Q&A](https://learn.microsoft.com/en-us/answers/questions/5346324/onedrive-takes-massive-storage-in-system-data-on-m)
- **OneDrive DB name:** no source names SyncEngineDatabase.db on macOS. Keep it as unverified, and treat the Windows-documented name as the closest analog.
- **Other gaps:** Photos.sqlite cloud columns, chat.db CloudKit columns, Dropbox nucleus.sqlite3, and the Box Drive, MEGA, pCloud and Sync.com Mac paths all lack a new source. Their earlier "[practitioner knowledge, unverified]" labels should stay.
