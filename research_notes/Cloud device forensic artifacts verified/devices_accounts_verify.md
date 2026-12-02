# Device-connection and account artifacts: verification pass (Dec 2026)

NOTE: In this session the sites listed as reachable did NOT resolve: specterops.io, blog.elcomsoft.com, and theiphonewiki.com all returned ENOTFOUND, which means they are outside the session's network allowlist. Because of that, I did not try the other listed sites (rootguard, sans.org, forensics.wiki, magnetforensics, hacktricks). The findings below come from search-result snippets only, and the items marked UNVERIFIED are still open.

## iOS backups / ElcomSoft / lockdown records

### Takeaway
Backup Info.plist is confirmed to hold these keys: IMEI, IMEI 2, ICCID, ICCID 2, MEID, Phone Number, Phone Number 2, Serial Number, Product Type, Product Version, Last Backup Date, Device Name, and Display Name. The ElcomSoft 2026 USB article exists (Feb 2026), but I could not read its contents.

### Cited Findings
- The key list includes 'ICCID','ICCID 2','IMEI','IMEI 2','Last Backup Date','MEID','Phone Number','Phone Number 2','Product Name','Product Type','Product Version','Serial Number' — [iosbackup (PyPI)](https://pypi.org/project/iosbackup/)
- Info.plist Phone Number is the number at the time of backup, and Device Name / Display Name indicate the owner — [Practical Mobile Forensics (O'Reilly)](https://www.oreilly.com/library/view/practical-mobile-forensics/9781838647520/c93d2b24-5503-464c-a183-543a7599aae9.xhtml)
- Backup paths: macOS uses ~/Library/Application Support/MobileSync/Backup, and Windows uses ...\Apple Computer\MobileSync\Backup — same source. iPhone Wiki is no longer updated and has moved to The Apple Wiki — [theiphonewiki](https://theiphonewiki.com/wiki/ITunes_Backup)
- ElcomSoft "USB Device Forensics on Windows 10 and 11" was published Feb 2026. Its content was NOT read — [ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
- ElcomSoft 2026 (from search summary): iOS 26.4 (24 Mar 2026) enables Stolen Device Protection by default, and 26.4.1 extends this to MDM devices. Pairing records have a limited lifetime and still need an unlocked iPhone because of USB Restricted Mode. A record taken from the owner's computer may avoid tripping SDP. These are vendor claims — [ElcomSoft SDP](https://blog.elcomsoft.com/2026/06/forensic-implications-of-apple-stolen-device-protection/); [Agent install alternatives](https://blog.elcomsoft.com/2026/06/bypassing-stolen-device-protection-alternative-ways-of-installing-the-extraction-agent/)
- The 2016 baseline: records worked >48h after the last unlock — [ElcomSoft 2016](https://blog.elcomsoft.com/2016/11/forensic-implications-of-ios-lockdown-pairing-records/)
- UNVERIFIED: whether the Apple Devices app writes lockdown records to C:\ProgramData\Apple\Lockdown.

## Windows USB / Bluetooth

### Takeaway
I confirmed the USBSTOR Properties GUID {83da6326-97a6-4088-9453-a1923f573b29}. Its 0064 value is first install, 0066 is last arrival, and 0067 is last removal, all stored as FILETIME. Sources describe 0064/0066 inconsistently ("first connect" vs "first install"), so check against your tool.

### Cited Findings
- Plaso: 0064 is the driver first-installation time, 0066 is last arrival, and 0067 is last removal — [plaso usbstor plugin](https://plaso.readthedocs.io/en/stable/_modules/plaso/parsers/winreg_plugins/usbstor.html)
- DFIR-ORC maps these to usbstor_first_install, usbstor_last_arrival, and usbstor_last_removal — [ANSSI DFIR-ORC](https://anssi-fr.github.io/dfir-ogre-documentation/built-in-plugins/file-system/mass_storage/)
- Cheatsheet listing (not read) — [RootGuard](https://rootguard.gitbook.io/cyberops/defensive-security/digital-forensics-and-incident-response-dfir/incident-response/usb-and-external-device-forensics-soc-analyst-cheatsheet)
- UNVERIFIED in this pass: MountPoints2, setupapi.dev.log, DriverFrameworks-UserMode events 2003/2100/2102, and BTHPORT\Parameters\Devices values (LastSeen/LastConnected). The earlier notes remain the reference for these.

## Phone Link / Samsung Smart Switch, macOS Bluetooth/Find My/relay/Photos

### Takeaway
Nothing new was verified, because no searches or fetches were possible within budget and the allowlist. The earlier devices.md claims stand as they were.

### Cited Findings
- No new sources.

## SpecterOps AAD BrokerPlugin / TokenBroker / IdentityCRL / Chrome account_info

### Takeaway
The SpecterOps page is still unreachable (DNS blocked), so the .tbres, LocalState, and IdentityCRL details remain UNVERIFIED.

### Cited Findings
- Post exists: [SpecterOps, 3 Nov 2025](https://specterops.io/blog/2025/11/03/unpacking-the-aad-broker-localstate-cache/). Its contents were not retrieved.

## Preservation: 18 USC 2703(f)

### Takeaway
Confirmed: providers must preserve records for 90 days, extended by another 90 days on a renewed request, pending legal process. The provider retention specifics (Google/Microsoft/Dropbox/Box) were not re-verified.

### Cited Findings
- "Records... shall be retained for a period of 90 days, which shall be extended for an additional 90-day period upon a renewed request" — [18 USC 2703 (govinfo)](https://www.govinfo.gov/content/pkg/USCODE-2024-title18/html/USCODE-2024-title18-partI-chap121-sec2703.htm); [Cornell LII](https://www.law.cornell.edu/uscode/text/18/2703)
- Critics: the ACLU argues it allows warrantless preservation for up to half a year — [ACLU](https://www.aclu.org/blog/privacy-technology/internet-privacy/government-cannot-force-e-mail-companies-copy-and-save-your)
