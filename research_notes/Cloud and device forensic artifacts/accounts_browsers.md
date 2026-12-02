# Cloud Accounts and Web-Based Data Sources: Browser, Credential, Email and Account Artifacts (Windows and macOS)

Research note: the network restricted some fetches (specterops.io did not resolve), so most findings come from search-result summaries rather than full-page reads. Items listed only under Inferences are practitioner knowledge that this session did not source. Verify them on test images before using them in a report.

## Browser history, cookies, login data and sync profiles

### Takeaway
Chromium profiles (Chrome and Edge) and Safari hold the core evidence of web use of iCloud.com, Drive, OneDrive, Dropbox, WeTransfer, MEGA and similar services: History URLs, Cookies (which show a live session to a domain), Login Data (which shows an account username per site), and the Preferences JSON (which shows the signed-in browser account). Edge also auto-signs in with the operating system's MSA or Entra account.

### Cited Findings
- Chrome profile path on Windows: `%LOCALAPPDATA%\Google\Chrome\User Data\Default` (other profiles are `Profile N`). On macOS: `~/Library/Application Support/Google/Chrome/Default/`. — [skills.sh Hindsight guide](https://skills.sh/mukul975/anthropic-cybersecurity-skills/analyzing-browser-forensics-with-hindsight); [Foxton Forensics](https://foxtonforensics.com/browser-history-examiner/chrome-data)
- `History` is a SQLite file. The `urls` table holds browsing history and `visits` holds visit type and timestamps. `Login Data` has a `logins` table with encrypted passwords. `Cookies` has a `cookies` table and lives in the `Network` subfolder in newer builds. `Web Data` has autofill. — [Magnet Forensics: Chrome artifact profile](https://www.magnetforensics.com/blog/artifact-profile-google-chrome/); [forensics.wiki](https://forensics.wiki/google_chrome/); [SANS Chrome forensics](https://sans.org/blog/google-chrome-forensics)
- Chrome stores its configuration in a `Preferences` JSON file per profile, with an HMAC-protected `Secure Preferences` copy. — [forensics.wiki](https://forensics.wiki/google_chrome/); [Belkasoft](https://belkasoft.com/browser-forensics-windows)
- `account_info` in Preferences is described as an array of the Google accounts associated with the profile, including email addresses and account IDs. — [kb-macfor-io Chrome Preferences](https://kb-macfor-io.pages.dev/docs/browsers/chrome/preferences). One DFIR cheatsheet lists `account_info` only for Edge, which conflicts with this. — [RootGuard browser cheatsheet](https://rootguard.gitbook.io/cyberops/defensive-security/dfir/window-forensics/browser-forensics-dfir-workflow-and-cheatsheet)
- Chrome sync data can include account information and the other devices that sync through the Google account. — [Magnet Forensics](https://www.magnetforensics.com/blog/artifact-profile-google-chrome/)
- Edge supports profile sign-in with an Entra ID (AAD), MSA or domain account. It auto-signs in with the operating system's default account (MSA) and, on Entra- or hybrid-joined devices, with the Entra account. Enterprise setups can have separate MSA ("personal") and Entra ("work") profiles. — [Microsoft Learn: Edge identity](https://learn.microsoft.com/deployedge/microsoft-edge-security-identity); [Edge personal browser policies](https://learn.microsoft.com/DeployEdge/edge-learnmore-personal-browser-policies)
- Safari: `~/Library/Safari/History.db` (tables `history_items` and `history_visits`), plus `Downloads.plist` and `Bookmarks.plist`. — [HackTricks browser artifacts](https://book.hacktricks.xyz/generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/browser-artifacts)
- Chrome and Safari use different timestamp epochs, so convert each one before reporting times. — [HackTricks](https://book.hacktricks.xyz/generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/browser-artifacts)

### Inferences
- Useful domain filters for History, Cookies and Login Data: icloud.com (and www.icloud.com/iclouddrive, /photos), appleid.apple.com, drive.google.com, photos.google.com, mail.google.com, takeout.google.com, accounts.google.com, onedrive.live.com, *.sharepoint.com, *-my.sharepoint.com, login.microsoftonline.com, login.live.com, dropbox.com, app.box.com, wetransfer.com / we.tl, mega.nz, mega.io. A takeout.google.com or privacy.apple.com visit suggests a bulk export.
- In the History `downloads` table and `downloads_url_chains`, URLs from these services show content that was pulled down from the cloud. Upload evidence mostly comes from page titles and URL paths, not files.
- Login Data `username_value` (stored in the clear) identifies the account per site even without decrypting the password. Firefox equivalents: `places.sqlite`, `cookies.sqlite`, `logins.json` + `key4.db` (from practitioner knowledge, not sourced here).
- The Edge Preferences JSON likely carries account and sync fields similar to Chrome's, but field names were not confirmed for 2026 builds.

### Gaps
- No primary (Chromium source) confirmation of the exact `account_info` and `google.services` schema as of 2026.
- Firefox profile paths and Safari cloud-tab and iCloud-sync artifacts were not sourced in this session.

## Windows Credential Manager, WAM/TokenBroker, AAD/Entra join, IdentityCRL; macOS Keychain, Accounts4.sqlite

### Takeaway
On Windows, signed-in cloud identities show up in Credential Manager vaults (DPAPI), the WAM/TokenBroker caches, the CloudDomainJoin registry key (Entra tenant and join user), and the IdentityCRL keys (MSA). On macOS, Accounts4.sqlite (table ZACCOUNT) lists Internet Accounts such as iCloud and Google.

### Cited Findings
- Credential Manager stores credentials in `%LOCALAPPDATA%\Microsoft\Vault` and `%APPDATA%\Microsoft\Vault` (plus `Credentials` folders). Each vault has a `Policy.vpol` file whose AES keys are DPAPI-protected. — [MITRE ATT&CK T1555.004](https://attack.mitre.org/techniques/T1555/004/); [SpecterOps SharpDPAPI vaults docs](https://docs.specterops.io/ghostpack-docs/SharpDPAPI-mdx/commands/vaults)
- SharpDPAPI decrypts Credential Manager files using masterkeys, domain backup keys or user credentials. — [SpecterOps SharpDPAPI credentials](https://docs.specterops.io/ghostpack-docs/SharpDPAPI-mdx/commands/credentials)
- A OneDrive cached credential for an O365 E5 tenant was observed in Credential Manager on a system where OneDrive was signed in. — [MDSec](https://www.mdsec.co.uk/?p=2469)
- WAM, introduced with Windows 10, centralizes token acquisition and caching. TokenBroker, CloudExperienceHost and WebAccountManager mediate token acquisition, caching and renewal. Access tokens last about 60 to 90 minutes. — [Varonis](https://www.varonis.com/blog/azure-token-exposure-in-windows-processes)
- SpecterOps published research on the AAD Broker plugin's LocalState cache in November 2025. Only the title was retrieved, because the page was blocked in this session. — [SpecterOps](https://specterops.io/blog/2025/11/03/unpacking-the-aad-broker-localstate-cache/)
- WAM account entries can persist after MSAL removal and deletion of the token cache file. This is anecdotal. — [Microsoft Q&A](https://learn.microsoft.com/en-in/answers/questions/1687659/how-to-clear-the-account-list-in-the-web-account-m)
- Entra join: `HKLM\SYSTEM\CurrentControlSet\Control\CloudDomainJoin`. Under `JoinInfo\<GUID>` are values including the tenant ID and the email of the user who joined the device. `TenantInfo\<tenantId>` holds the tenant display name. Microsoft's Device Registration Troubleshooter collects this key along with the AAD operational and analytic event logs. — [Microsoft dsregtool sample](https://learn.microsoft.com/samples/azure-samples/dsregtool/dsregtool); [Microsoft Tech Community thread](https://techcommunity.microsoft.com/discussions/windowspowershell/question-script-to-see-if-device-is-azure-ad-joined/3486418)
- dsregcmd /status output is sometimes wrong, and the registry is the more durable evidence. — [same Tech Community thread](https://techcommunity.microsoft.com/discussions/windowspowershell/question-script-to-see-if-device-is-azure-ad-joined/3486418)
- IdentityCRL: a single unverified LinkedIn source says `HKCU\...\IdentityCRL\ExtendedProperties` holds an MSA-linked GlobalDeviceID in the `LID` value. — [LinkedIn post (weak)](https://hk.linkedin.com/in/jeff-hf-lau)
- macOS Internet Accounts: Accounts4.sqlite replaced Accounts3.sqlite in macOS 10.12. Usernames are in `ZACCOUNT.ZUSERNAME`. — [Jamf community](https://community.jamf.com/t5/jamf-pro/removing-accounts-from-internet-accounts/td-p/179654); [gist script](https://gist.github.com/smaddock/628615507c96a8329de95c02cf6de9b7). Apple does not publish the schema. — [Mac Fan](https://macfan.book.mynavi.jp/article/m75685/). The database may be corrupt and need `.recover`. — [Reddit via redlib](https://redlib.hbubli.cc/r/MacOS/comments/1csix1b/trying_to_recover_a_broken_installation)
- The mac_apt INETACCOUNTS plugin parses configured internet accounts (iCloud, Google, LinkedIn, Facebook). — [mac_apt](https://github.com/Lazza/mac_apt)

### Inferences
- Practitioner paths, not sourced here: Accounts4.sqlite lives at `~/Library/Accounts/Accounts4.sqlite`. Join ZACCOUNT to ZACCOUNTTYPE for the service type. The login keychain is `~/Library/Keychains/login.keychain-db`, and the iCloud/local-items keychain is `~/Library/Keychains/<UUID>/keychain-2.db`. MobileMeAccounts.plist (`~/Library/Preferences/MobileMeAccounts.plist`) shows the Apple ID signed into iCloud.
- Practitioner paths, not sourced here: the WAM/AAD broker caches are under `%LOCALAPPDATA%\Packages\Microsoft.AAD.BrokerPlugin_cw5n1h2txyewy\` and `%LOCALAPPDATA%\Microsoft\TokenBroker\Cache\*.tbres` (DPAPI-protected JSON that names accounts and resources). MSA account keys are under `HKCU\Software\Microsoft\IdentityCRL\` and `HKLM\SAM` / `HKLM\SOFTWARE\Microsoft\IdentityStore\Cache`. A local account linked to an MSA shows an email-style InternetUserName in the SAM.

### Gaps
- No primary documentation of TokenBroker `.tbres` content or AAD BrokerPlugin LocalState structure (the SpecterOps fetch was blocked).
- IdentityCRL semantics are unverified.

## Email clients, Office MRU, jump lists, LNK and shellbags

### Takeaway
Office MRU keys in NTUSER.DAT are split per identity (LiveId_ = MSA, AD_ = Entra/ADAL), which ties document access to cloud accounts. Their value as evidence of OneDrive/SharePoint URLs is contested, so validate it on test data. Mailbox content (OST/PST, Apple Mail) should be searched for sharing and notification emails from cloud services.

### Cited Findings
- Office MRU path: `NTUSER.DAT\Software\Microsoft\Office\<ver>\<app>\User MRU\LiveId_####\File MRU`, with an `AD_####` variant for Entra/ADAL identities. Values embed a FILETIME, for example `[F00000000][T01D7A5B69601F2E0]*path`. — [Binalyze Office MRU](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/officemru); [nk0 DFIR File MRU](https://nk0.gitbook.io/dfir/windows/forensics/evidence-of-execution/office-apps-forensics/file-mru); [Cyber Triage](https://www.cybertriage.com/artifact/office-mru-registry/)
- A 2026 blog says the MRU can reflect OneDrive/SharePoint interactions but that cloud-native opens are often missing. It also covers Word "Reading Locations". — [Digital Investigator blog, Jun 2026](https://digitalinvestigator.blogspot.com/2026/06/microsoft-office-file-mru-and-trust.html). A Microsoft community answer says the User MRU branches reflect the account logged into Office, not the OneDrive/SharePoint accounts. — [Tech Community](https://techcommunity.microsoft.com/discussions/excelgeneral/update-excel-files-path-from-old-folder-to-new-folder-inside-pinned-and-search-r/4233767/replies/4235185)
- Seatbelt has an `OfficeMRUs` command for live triage. — [SpecterOps Seatbelt docs](https://docs.specterops.io/ghostpack-docs/Seatbelt-mdx/commands/officemrus.md)

### Inferences
- Practitioner knowledge, not sourced here: Outlook OST/PST files are at `%LOCALAPPDATA%\Microsoft\Outlook\*.ost` (new Outlook keeps cloud-only data with a local cache under `%LOCALAPPDATA%\Microsoft\Olk`). Apple Mail is at `~/Library/Mail/V10/` with `Envelope Index`. Search for senders such as no-reply@dropbox.com, drive-shares-noreply@google.com, noreply@wetransfer.com, icloud.com and Microsoft "shared with you" mails, and for Google/Apple new sign-in alerts and Takeout-ready emails.
- Jump lists (AutomaticDestinations), LNK files and shellbags that reference `C:\Users\<u>\OneDrive - <Tenant>\`, `iCloudDrive`, `Dropbox` or https SharePoint URLs show access via sync or browser. Office "Recent" for SharePoint documents often records the https URL.

### Gaps
- No sourced confirmation of how Office records https SharePoint URLs (in the MRU vs. the `Office\16.0\Common\...` roaming MRU caches).

## Messaging/collaboration apps and password managers

### Takeaway
Teams, Slack and other Electron/WebView2 apps store data in Chromium LevelDB/IndexedDB. These stores can reveal tenant accounts, shared links to cloud files, and deleted messages. Commercial tools often under-parse them.

### Cited Findings
- Teams classic: `%APPDATA%\Microsoft\Teams\IndexedDB\https_teams.microsoft.com_0.indexeddb.leveldb\` and the macOS equivalent under `~/Library/Application Support/Microsoft/Teams/`. The client moved from Electron to WebView2 in 2023, so these paths may not apply to current builds. — [Foxton Forensics](https://foxtonforensics.com/blog/post/investigating-microsoft-teams-indexeddb-data); [CEUR-WS paper](https://ceur-ws.org/Vol-4198/paper14.pdf)
- Slack: `%APPDATA%\Slack\Local Storage\leveldb`, with images in `Cache_data`. — [Medium, Verhaeghe](https://medium.com/@jeroenverhaeghe/forensics-finding-slack-chat-artifacts-d5eeffd31b9c)
- A DoD DC3 bulletin says Electron app data is often unreadable by commercial forensic tools. A Purdue thesis found that tools missed Teams artifacts that manual analysis recovered. — [DC3 bulletin](https://content.govdelivery.com/accounts/USDODDC3/bulletins/2e031f4); [Purdue thesis](https://hammer.purdue.edu/articles/thesis/A_Forensic_Analysis_of_Microsoft_Teams/15091329); [Magnet LevelDB view](https://www.magnetforensics.com/blog/leveling-the-playing-field-with-the-leveldb-view-in-magnet-axiom-and-axiom-cyber/)

### Inferences
- New Teams (practitioner knowledge, not sourced here): `%LOCALAPPDATA%\Packages\MSTeams_8wekyb3d8bbwe\LocalCache\Microsoft\MSTeams\EBWebView\`. The password manager vault inventory (1Password, Bitwarden, browser-built-in, Apple Passwords/iCloud Keychain) lists saved sites, which names further cloud stores. Vault entries for mega.nz, dropbox.com and similar sites are strong leads even when the contents are encrypted.

### Gaps
- No sourced paths for WhatsApp desktop, Telegram (tdata), new Teams or password-manager vaults in this session.

## Preserving and obtaining cloud data legally

### Takeaway
Send preservation requests immediately. Apple holds a one-time snapshot for 90 days, renewable once per request. Google preserves only existing data and discloses nothing until valid legal process arrives, and it normally notifies the user. US content requires a warrant.

### Cited Findings
- Apple preserves a one-time pull of existing user data for 90 days, extendable by 90 days on a renewed request. US content requires a search warrant based on probable cause. — [Apple Legal Process Guidelines (US)](https://www.apple.com/ca/privacy/docs/legal-process-guidelines-us.pdf)
- Google: a preservation request sets aside existing data (not future data) while process is obtained. Google requires valid legal process absent an emergency and emails the user before disclosure. Preservation requests are counted separately in its transparency report. — [Google: government requests](https://policies.google.com/terms/information-requests?hl=en_AU); [Transparency FAQ](https://support.google.com/transparencyreport/answer/9713961?hl=en)
- Civil litigants and criminal defendants have separate Google channels. — [Google civil subpoenas](https://support.google.com/faqs/answer/6151275?hl=en); [Defendant requests](https://support.google.com/faqs/answer/7269563?hl=en)

### Inferences
- With owner consent, self-service exports are often the fastest route: Google Takeout, Apple privacy.apple.com "obtain a copy of your data", Microsoft account privacy dashboard export, Dropbox/Box admin exports, and Microsoft Purview eDiscovery for M365 tenants. Do not log in with seized credentials without legal authority. For US providers, preservation is governed by 18 U.S.C. 2703(f), whose 90-day term is renewable (not verified in this session).

### Gaps
- Google's preservation duration, and the retention policies of Microsoft, Dropbox, Box, WeTransfer and MEGA, were not sourced.
