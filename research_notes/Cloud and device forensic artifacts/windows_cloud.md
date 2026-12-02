# Windows Cloud Storage Client Forensic Artifacts (OneDrive, Google Drive, Dropbox, Box, iCloud, MEGA, Nextcloud, others)

Research note: this session's network blocked sans.org, forensics.wiki, belkasoft.com, hacktricks and group-ib.com pages, so their content below comes from search-result snippets only (labelled as such). GitHub pages and raw KAPE target files were fetched directly.

## Exact paths and file names per service

### Takeaway
Nearly all metadata for modern clients sits under `%LocalAppData%` of the user: `Microsoft\OneDrive`, `Google\DriveFS`, `Dropbox` (plus `instance*`), `Box\Box`, `Mega Limited\MEGAsync`. The SANS/KAPE target set (Chad Tilbury, Brian Maloney) is the de facto collection standard.

### Cited Findings
**OneDrive (personal and business)**
- KAPE OneDrive_Metadata v2.0 (Tilbury/Maloney) collects `C:\Users\%user%\AppData\Local\Microsoft\OneDrive\` recursively — [KapeFiles OneDrive_Metadata.tkape](https://raw.githubusercontent.com/EricZimmerman/KapeFiles/master/Targets/Apps/OneDrive_Metadata.tkape)
- Settings: `AppData\Local\Microsoft\OneDrive\settings\Business<1-9>` or `\Personal`; logs: `AppData\Local\Microsoft\OneDrive\logs\Business<1-9>`, `\Personal` (and `\Common` per forensics.wiki snippet) — [OneDriveExplorer](https://github.com/Beercow/OneDriveExplorer); [forensics.wiki snippet](https://forensics.wiki/microsoft_onedrive/)
- Legacy `<UserCid>.dat` / `<UserCid>.dat.previous` (and `<CID>.ini`) in the settings folder hold the folder tree; newer versions use SQLite databases instead — [OneDriveExplorer](https://github.com/Beercow/OneDriveExplorer); [NEC blog snippet](https://jpn.nec.com/cybersecurity/blog/240607/index.html)
- `SyncEngineDatabase.db` contains `od_GraphMetadata_Records` (who created/last modified a file) and, since schema v21, `od_HydrationData` (first time a file was downloaded/hydrated) — [malwaremaloney blog (snippet)](https://malwaremaloney.blogspot.com/2024)
- Logs are proprietary binary `.odl/.odlgz/.odlsent/.aold`; strings obfuscated, decoded with `ObfuscationStringMap.txt` or (newer) `general.keystore` — [ydkhatri/OneDrive](https://github.com/ydkhatri/OneDrive); [OneDriveExplorer](https://github.com/Beercow/OneDriveExplorer); [Plaso onedrive parser](https://plaso.readthedocs.io/en/stable/_modules/plaso/parsers/onedrive.html)
- Default sync folder `%UserProfile%\OneDrive` (personal) and `%UserProfile%\OneDrive - <company>` (business) — [NEC blog snippet](https://jpn.nec.com/cybersecurity/blog/240607/index.html)

**Google Drive for Desktop (DriveFS) / Backup and Sync (legacy)**
- `C:\Users\%user%\AppData\Local\Google\DriveFS\` is the same for Drive for Desktop and older Drive File Stream; `AppData\Local\Google\Drive\` is the legacy Google Drive / Backup and Sync — [KapeFiles GoogleDrive_Metadata.tkape](https://raw.githubusercontent.com/EricZimmerman/KapeFiles/master/Targets/Apps/GoogleDrive_Metadata.tkape)
- Per-account subfolder `DriveFS\<account ID>\` with `metadata_sqlite_db` (items table, parent/child relations), `content_cache` (cached file content, legacy flat or chunked `d*/d*/<key>`), and `chunks.db` (`ranges` table) — [DriveFS Sleuth](https://github.com/AmgdGocha/DriveFS-Sleuth); [Reddit snippet](https://redlib.hbubli.cc/r/computerforensics/comments/1kl7thp/google_drivefs_extractor)
- Multiple Google accounts log into one DriveFS folder; attribution requires mapping account-ID folders — [Medium, Ann Bransom (snippet)](https://medium.com/@annbransom/hunting-for-file-deletion-artifacts-in-google-file-stream-data-7f24a6cca06b)
- Legacy client used `mirror_sqlite.db` (and `snapshot.db` per common knowledge — unverified here) — [search snippet, preprints.org](https://www.preprints.org/manuscript/201812.0345/v1/download)

**Dropbox**
- KAPE Dropbox_Metadata collects `AppData\Local\Dropbox\info.json` (Dropbox folder location), `host.db`/`host.dbx` (base64 local path, decode each line separately), `machine_storage\tray-thumbnails.db` (references to images once in Dropbox), `AppData\Local\Dropbox\instance*\` (multiple SQLite DBs of activity/contents), and `AppData\Roaming\Microsoft\Protect\*` for offline decryption — [KapeFiles Dropbox_Metadata.tkape](https://raw.githubusercontent.com/EricZimmerman/KapeFiles/master/Targets/Apps/Dropbox_Metadata.tkape)
- `instance1\sync_history.db`: sync events with file names, action, direction, timestamps; Plaso has a parser for its `sync_history` table — [Plaso dropbox plugin](https://plaso.readthedocs.io/en/latest/_modules/plaso/parsers/sqlite_plugins/dropbox.html); [Belkasoft (snippet)](https://belkasoft.com/investigating_dropbox_desktop_app)
- Classic encrypted DBs: `filecache.dbx`, `config.dbx`, `sigstore.dbx`, `deleted.dbx` in Local/Roaming Dropbox folders (encrypted since 2012) — [HackTricks (snippet)](https://book.hacktricks.xyz/generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/local-cloud-storage); [Forensic Focus](https://www.forensicfocus.com/news/new-free-tool-decrypting-the-dropbox-filecache-dbx-file/)

**Box Drive / Box Sync (legacy)**
- KAPE BoxDrive_Metadata collects `AppData\Local\Box\Box\` (Box Drive) and `AppData\Local\Box Sync\` (legacy Box Sync), recursively; companion BoxDrive_UserFiles target exists — [KapeFiles BoxDrive_Metadata.tkape](https://raw.githubusercontent.com/EricZimmerman/KapeFiles/master/Targets/Apps/BoxDrive_Metadata.tkape)
- SANS notes Box Drive was among the first to implement on-demand (virtual) files, followed by OneDrive and Dropbox Smart Sync — [SANS (snippet)](https://www.sans.org/blog/cloud-storage-acquisition-from-endpoint-devices)

**iCloud for Windows**
- iCloud Drive default `C:\Users\<user>\iCloud Drive` (relocatable in newer versions) — [Apple Support](https://support.apple.com/guide/icloud-windows/icw0144825a5/icloud)

**MEGA / Nextcloud / others**
- MEGAsync metadata: `AppData\Local\Mega Limited\MEGAsync\` — [KapeFiles Megasync.tkape](https://raw.githubusercontent.com/EricZimmerman/KapeFiles/master/Targets/Apps/Megasync.tkape)
- Nextcloud sync folder includes a SQLite database of file metadata (sync journal) — [Group-IB (snippet)](https://www.group-ib.com/blog/nextcloud/)

### Inferences
- Collecting entire `%LocalAppData%` subtrees per vendor (as KAPE does) is safer than file-level masks since file names change between versions.
- Examiners should expect both legacy and current artifacts on long-lived systems (e.g. `Google\Drive` plus `Google\DriveFS`; `Box Sync` plus `Box\Box`).

### Gaps
- Could not verify Box Drive file names (commonly cited `sync.db`, `streemsfs.db`, `metrics.db` under `Box\Box\data`) — no source reachable.
- Could not verify Dropbox `nucleus.sqlite3`/`aggregation.dbx` roles in current clients.
- No reachable source documented iCloud for Windows metadata (e.g. `AppData\Local\Apple Inc\CloudDocs` / `Packages\AppleInc.iCloud_*` for the Store version) or iCloud Photos folders; pCloud, Sync.com, Amazon Photos not covered by any fetched source.

## Registry keys, sync roots and account identifiers

### Takeaway
NTUSER `Software\Microsoft\OneDrive\Accounts\{Personal|Business1..}` yields email, CID and folder; SOFTWARE `...\Explorer\SyncRootManager` enumerates every Cloud Files API provider with Windows SID and account ID; Dropbox keeps DPAPI key blobs in NTUSER `Software\Dropbox\ks`/`ks1`.

### Cited Findings
- OneDrive account values read per user: `Business`, `ServiceEndpointUri`, `SPOResourceId`, `UserEmail`, `UserFolder`, `UserName` (personal: UserEmail, UserFolder) — [Metasploit enum_onedrive](https://codeclimate.com/github/rapid7/metasploit-framework/modules/post/windows/gather/enum_onedrive.rb/source)
- `UserFolder` under `Accounts\<Personal|Business>` sets local sync folder location — [NEC blog snippet](https://jpn.nec.com/cybersecurity/blog/240607/index.html)
- Sync roots registered under `HKLM\Software\Microsoft\Windows\CurrentVersion\Explorer\SyncRootManager\[provider ID]![Windows SID]![Account ID]\UserSyncRoots\[SID]` — [Microsoft Learn, integrate cloud storage](https://learn.microsoft.com/en-us/windows/win32/shell/integrate-cloud-storage)
- OneDriveExplorer uses the user hive to resolve OneDrive mount points — [OneDriveExplorer](https://github.com/Beercow/OneDriveExplorer)
- Dropbox `HKCU\Software\Dropbox\ks` and `ks1` hold the encrypted (DPAPI) keys for its databases — [Belkasoft (snippet)](https://belkasoft.com/bec/en/decrypting_dropbox.asp); [HackTricks (snippet)](https://book.hacktricks.xyz/generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/local-cloud-storage)
- Academic Windows 11 study: file path of each uploaded OneDrive file and linked email are recoverable — [IJCDS paper](https://iiict.uob.edu.bh/IJCDS/papers/IJCDS160102_1570906411.pdf)

### Inferences
- SyncRootManager is a vendor-neutral starting point: any cfapi provider (OneDrive, Dropbox, Google Drive, Box, iCloud, pCloud, Nextcloud VFS) registers there, so it quickly lists installed on-demand services per SID.
- Shell namespace (CLSID under `Software\Classes\CLSID` with `System.IsPinnedToNameSpaceTree`) and Desktop\NameSpace entries also show nav-pane cloud providers (general Windows knowledge; not sourced here).

### Gaps
- No source confirmed exact SyncRootManager values (DisplayNameResource, Flags, UserSyncRoots path) per vendor, nor Google/Box/iCloud registry keys.

## Cloud-only, deleted, shared files and linked accounts

### Takeaway
Client databases list files never downloaded (placeholders) — the image only holds content for hydrated items; DriveFS and OneDrive DBs/logs also expose trash/deleted entries, shared items and creators/modifiers.

### Cited Findings
- Locally cached files are captured by volume imaging; cloud-only placeholders are not, and accessing reparse points on a live system may trigger downloads — [SANS (snippet)](https://www.sans.org/blog/cloud-storage-acquisition-from-endpoint-devices)
- OneDrive sync root supports local files, cloud-only placeholders and Files On-Demand — [Elcomsoft](https://blog.elcomsoft.com/2026/03/the-cuser-data-in-windows-forensics/)
- OneDrive `od_HydrationData` records first hydration; `od_GraphMetadata_Records` records creator/last modifier (relevant to shared items) — [malwaremaloney (snippet)](https://malwaremaloney.blogspot.com/2024)
- OneDriveExplorer combines `$Recycle.Bin` with OneDrive data to locate deleted files — [OneDriveExplorer](https://github.com/Beercow/OneDriveExplorer)
- DriveFS Sleuth: trashed items, inactive records whose items no longer exist, orphan cache files, older content versions, items "shared with" the account, mirrored folders, connected device configuration, per-account filtering by email/ID — [DriveFS Sleuth](https://github.com/AmgdGocha/DriveFS-Sleuth)
- Dropbox `tray-thumbnails.db` references images at one time in the Dropbox; `sync_history.db` logs uploads/downloads/deletes — [KapeFiles Dropbox](https://raw.githubusercontent.com/EricZimmerman/KapeFiles/master/Targets/Apps/Dropbox_Metadata.tkape); [Plaso](https://plaso.readthedocs.io/en/latest/_modules/plaso/parsers/sqlite_plugins/dropbox.html)
- iCloud for Windows v7 automatically downloaded all iCloud Drive files (relevant to older images) — [Apple Support (snippet)](https://support.apple.com/guide/icloud-windows/icw0144825a5/icloud)

### Inferences
- A metadata row with no local content (or cfapi placeholder with reparse tag) is the indicator of cloud-only data that requires legal process to the provider.
- SQLite WAL files must be collected alongside DBs; a PowerShell module parses DriveFS WAL for recent/deleted records ([PowerShell Gallery](https://www.powershellgallery.com/profiles/Sepia)).

### Gaps
- No source on Box or iCloud deleted/shared-file indicators.

## Encryption issues and tools

### Takeaway
Dropbox databases are DPAPI-protected (need ks key + user master keys + password/SYSTEM/SECURITY); OneDrive logs are obfuscated/keystore-encrypted; DriveFS metadata is plain SQLite plus protobuf.

### Cited Findings
- Dropbox decryption needs NTUSER `Software\Dropbox\ks\client`, SYSTEM and SECURITY hives, `AppData\Roaming\Microsoft\Protect` master keys and user credentials; tools: DataProtectionDecryptor, DPAPIck, Magnet free Dropbox Decryptor, IEF (live, v5.8), DBCrack — [HackTricks (snippet)](https://book.hacktricks.xyz/generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/local-cloud-storage); [Forensic Focus](https://www.forensicfocus.com/news/new-free-tool-decrypting-the-dropbox-filecache-dbx-file/); [dbdec](https://github.com/nannib/dbdec)
- Conflict: Belkasoft says sync_history.db uses SQLite Encryption Extension in one article and is unencrypted in another — [Belkasoft 1](https://belkasoft.com/investigating_dropbox_desktop_app); [Belkasoft 2](https://belkasoft.com/bec/en/decrypting_dropbox.asp)
- OneDrive log tools: ydkhatri OneDrive parser, OneDriveExplorer (also SQLite + .dat), Plaso; OneDriveExplorer fails on some ODLs — [ydkhatri](https://github.com/ydkhatri/OneDrive); [OneDriveExplorer](https://github.com/Beercow/OneDriveExplorer); [malwaremaloney 2023 (snippet)](https://malwaremaloney.blogspot.com/2023)
- Google: DriveFS Sleuth (open source, 2024); KAPE target — [Help Net Security](https://www.helpnetsecurity.com/2024/01/04/drivefs-sleuth-investigating-google-drive-file-stream/)
- Commercial collection: Binalyze AIR has OneDrive logs, Google Drive DBs, Dropbox DB collections — [Binalyze](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/google-drive-databases)

### Gaps
- Could not confirm current Google DriveFS encryption of content_cache or Magnet AXIOM/Cellebrite coverage of 2025-26 client versions.
