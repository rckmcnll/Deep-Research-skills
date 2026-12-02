# Windows Cloud-Sync Forensic Artifacts: Verification Pass

Note on method: the brief said sans.org, forensics.wiki, belkasoft.com, hacktricks, group-ib, magnetforensics and arxiv.org were now reachable. In this session they were NOT. WebFetch to belkasoft.com, www.sans.org, arxiv.org, www.ncbi.nlm.nih.gov and kb.binalyze.com all failed with DNS ENOTFOUND (outside allowed network domains). Everything below comes from search-engine summaries and snippets only. Nothing here is verified from full pages. Most of the earlier gaps are still open.

## Box Drive / Box Sync databases

### Takeaway
UNVERIFIED. No indexed source names `sync.db`, `streemsfs.db` or `metrics.db` for Box Drive. The search engine also suggested "streemsfs" may be a misspelling. The confirmed facts are still only the KAPE collection paths from the earlier notes: `AppData\Local\Box\Box\` and the legacy `AppData\Local\Box Sync\`.

### Cited Findings
- A search for Box Drive with streemsfs.db/sync.db/metrics.db returned no source mentioning those files. SANS only says Box Drive was an early adopter of on-demand files — [SANS](https://www.sans.org/blog/cloud-storage-acquisition-from-endpoint-devices) (snippet)

### Inferences
- Treat the Box DB names as unconfirmed folklore until a lab test or full-text source confirms them.

### Gaps
- Table schemas and what each DB reveals: no source.

## Dropbox current client: nucleus.sqlite3, aggregation.dbx, sync_history.db

### Takeaway
`sync_history.db` is still the best-supported current artifact; Plaso has a parser for it (earlier notes). The encryption conflict in Belkasoft's articles is still unresolved, and search summaries show both statements. No indexed source describes `nucleus.sqlite3` or `aggregation.dbx`.

### Cited Findings
- Belkasoft (decrypting_dropbox): a Dropbox database "is encrypted using the SQLite Encryption Extension". It decrypts `config.dbx` using registry keys plus `instance.dbx` — [Belkasoft](https://belkasoft.com/bec/en/decrypting_dropbox.asp) (snippet)
- Belkasoft: "the database is not encrypted, so you can easily recover recent actions" (the sync history DB) — [Belkasoft](https://belkasoft.com/investigating_dropbox_desktop_app) (snippet). This contradicts the statement above if both refer to the same file. Full text is needed to tell.
- Binalyze describes Dropbox SQLite DBs as tracking local/cloud sync, sharing and account details — [Binalyze](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/dropbox-databases) (snippet)
- forensics.wiki: `config.dbx` is an encrypted variant of `config.db`. Paths are `AppData\Local\Dropbox` and `AppData\Roaming\Dropbox` — [forensics.wiki](https://forensics.wiki/dropbox/) (snippet)

### Inferences
- The likeliest reconciliation is that the legacy `.dbx` files (config/filecache) are SEE/DPAPI-encrypted, while the newer `sync_history.db` is plaintext. This is unconfirmed.

### Gaps
- nucleus.sqlite3 and aggregation.dbx: what they contain and whether they are encrypted. No source.

## iCloud for Windows (current)

### Takeaway
No source found for the Windows metadata DB paths, the registry keys, or how the account is identified. Only iOS/macOS CloudDocs material exists.

### Cited Findings
- CloudDocs research covers iOS (`/private/var/mobile/Library/Mobile Documents/com~apple~CloudDocs`) and macOS, not Windows — [Magnet Forensics](https://www.magnetforensics.com/blog/exploring-the-files-app-in-ios/) (snippet)
- A 2025 DFRWS/FSI paper, "From sync to seizure: a binary instrumentation…", may be relevant, but its content was not retrieved — [DFRWS PDF](https://dfrws.org/wp-content/uploads/2025/10/From-sync-to-seizure-A-binary-instrumentatio_2025_Forensic-Science-Internat.pdf)

### Gaps
- All iCloud for Windows specifics are still unverified. A lab test is recommended.

## SyncRootManager values; pCloud, Sync.com, Amazon Photos, MEGA

### Takeaway
Microsoft confirms the generic layout. The key is `HKLM\...\Explorer\SyncRootManager\<ProviderID>!<SID>!<AccountID>`, with a `DisplayNameResource` value and a `UserSyncRoots\<SID>` value giving the on-disk sync-root path. The provider ID is stable across app versions, and the AccountID lets one user have several accounts. No per-vendor values were found.

### Cited Findings
- Key layout, DisplayNameResource, UserSyncRoots and the stable provider ID — [Microsoft Docs (GitHub source)](https://github.com/MicrosoftDocs/win32/blob/docs/desktop-src/shell/integrate-cloud-storage.md)
- A Sync.com Windows-artifact study exists: "Retrieving and Identifying Remnants of Artefacts on Local Devices Using Sync.com Cloud" (Sensors 2025, 25(1):106). Its content was not retrieved — [PMC11722756](https://www.ncbi.nlm.nih.gov/pmc/articles/PMC11722756/); [MDPI](https://mdpi.com/1424-8220/25/1/106)

### Gaps
- pCloud, Amazon Photos: no sources. MEGA: only the KAPE path from the earlier notes.

## OneDrive .odl / SyncEngineDatabase (SANS); arXiv 2510.21246

### Takeaway
The SANS full text could not be read, so the OneDrive findings in the earlier notes stand. arXiv 2510.21246 is about self-hosted cloud (Nextcloud), not commercial sync clients.

### Cited Findings
- arXiv 2510.21246: "What's Next, Cloud? A Forensic Framework for Analyzing Self-Hosted Cloud Storage Solutions" by Külper, Hilgert, Breitinger and Lambertz. v1 was posted 24 Oct 2025 and v2 on 29 Oct 2025. It uses a Nextcloud case study and compares artifacts with Martini & Choo's study from more than ten years earlier. The framework adds device monitoring and API-based acquisition — [arXiv](https://arxiv.org/abs/2510.21246v1) (abstract via search)

### Gaps
- The paper's specific artifact findings were not retrieved.

## Commercial tool coverage (AXIOM, Cellebrite) as of 2026

### Takeaway
Only partial and older Magnet evidence was found. No 2026 statement on Windows sync-client coverage, and nothing for Cellebrite.

### Cited Findings
- Axiom Cyber 8.1 added a "Google Drive Desktop (Windows)" artifact — [Magnet blog](https://www.magnetforensics.com/blog/magnet-axiom-cyber-8-1-magnet-exhibit-builder-gmail-modern-attachments-and-more/) (snippet)
- Axiom Cyber 8.2 added Box.com client-credential authentication. This is a cloud API acquisition, not the endpoint client — [Magnet blog](https://magnetforensics.com/blog/magnet-axiom-cyber-8-2-translations-box-com-updates-cloud-acquisition-improvements-and-more) (snippet)
- Axiom 10.0 (latest found) highlights Apple Intelligence, ChatGPT and Google warrant returns. The search summary says nothing about sync clients — [Magnet blog](https://www.magnetforensics.com/blog/whats-new-in-magnet-axiom-10-0-smarter-artifacts-faster-insight-and-stronger-intelligence/) (snippet)

### Gaps
- Cellebrite and the full 2026 Magnet artifact lists: not found.
