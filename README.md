# ThinkPad Fingerprint Touch

Two Windows tools for a compatible ThinkPad T470 fingerprint reader: match a fingerprint already enrolled in Windows, or test the sensor without identification. No pip packages required.

## Identify an enrolled fingerprint

1. If needed, enroll your finger in Windows Settings → Accounts → Sign-in options → Fingerprint recognition (Windows Hello).
2. From this folder, run the following in a focused PowerShell window and touch the sensor when prompted:

```powershell
python -u fingerprint_identify.py --timeout 20
```

Windows matches the scan against its own enrollment database using [WinBioIdentify](https://learn.microsoft.com/en-us/windows/win32/api/winbio/nf-winbio-winbioidentify). A match reports the enrolled finger label when the driver provides it (for example, “right index”), plus the reader number. A nonmatch, unreadable scan, timeout, and Windows error each have a separate outcome. Exit codes: 0 matched, 1 platform/Windows error, 2 timeout, 3 no match, 4 unusable scan.

This is a local demo, not an authorization gate or replacement for Windows sign-in. It doesn't enroll or remove fingers, save raw scans/templates, print Windows account identifiers, or send anything over the network. Results depend on Windows biometric policy and the installed sensor driver. The timeout requests cancellation; a misbehaving driver might not return promptly.

## Test sensor touch only

```powershell
python -u fingerprint_test.py --timeout 20
```

This reports a touch and reader number without matching any fingerprint. Use it to distinguish reader access problems from enrollment or matching problems.

## Testing

`python -m unittest -v` runs mocked tests without Windows hardware. The original touch diagnostic worked on a T470; the identification script still needs a real Windows hardware test.
