# ThinkPad Fingerprint Touch

A one-shot Windows diagnostic for the ThinkPad T470 fingerprint reader. Touch the reader and the script reports whether Windows located the sensor, including its unit number or a Windows error code. It does not enroll or verify fingers, read images or templates, or unlock anything.

## Run it

Requires Windows, Python 3, and a fingerprint reader supported by Windows Biometric Framework with its driver installed. No pip packages required.

Open a standalone PowerShell window in this folder. Keep that window focused during the scan.

```powershell
python -u fingerprint_test.py --timeout 20
```

On an accessible sensor, the expected output ends with `Fingerprint touch detected on sensor unit N.` Exit status: `0` on touch, `1` on a Windows or platform error, `2` when the scan deadline triggers cancellation. The deadline requests cancellation through Windows; it cannot guarantee a broken driver returns promptly. Windows policy, driver support, or focus can prevent access even when the reader works for Windows sign-in.

The original diagnostic detected a touch on a ThinkPad T470. This packaged version has mocked tests for success, errors, cancellation, and cleanup, but has not been re-run on physical hardware.

```console
python -m unittest -v
```

Windows API reference: [WinBioLocateSensor](https://learn.microsoft.com/en-us/windows/win32/api/winbio/nf-winbio-winbiolocatesensor).
