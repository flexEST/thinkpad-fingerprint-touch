"""Report a Windows Biometric Framework sensor touch without enrolling or identifying anyone."""

import argparse
import ctypes as c
import os
import sys
import threading

U32 = c.c_uint32
WINBIO_TYPE_FINGERPRINT = 8
WINBIO_POOL_SYSTEM = 1
WINBIO_FLAG_DEFAULT = 0


def load_winbio():
    dll = c.WinDLL("winbio.dll")
    signatures = {
        "WinBioOpenSession": [
            U32, U32, U32, c.c_void_p, c.c_size_t, c.c_void_p, c.POINTER(U32)
        ],
        "WinBioLocateSensor": [U32, c.POINTER(U32)],
        "WinBioCancel": [U32],
        "WinBioCloseSession": [U32],
    }
    for name, args in signatures.items():
        fn = getattr(dll, name)
        fn.argtypes = args
        fn.restype = U32  # Keep the full HRESULT bit pattern for display.
    return dll


def run(bio, timeout, *, log=print, timer_factory=threading.Timer):
    session, unit = U32(), U32()
    status = bio.WinBioOpenSession(
        WINBIO_TYPE_FINGERPRINT, WINBIO_POOL_SYSTEM, WINBIO_FLAG_DEFAULT,
        None, 0, None, c.byref(session)
    )
    if status:
        log(f"Could not open biometric session: 0x{status:08X}")
        return 1

    timed_out = threading.Event()

    def cancel():
        timed_out.set()
        status = bio.WinBioCancel(session)
        log(f"Scan deadline reached; cancellation returned 0x{status:08X}.")

    try:
        log("Keep this PowerShell window focused and touch the sensor.")
        timer = timer_factory(timeout, cancel)
        timer.daemon = True
        timer.start()
        try:
            status = bio.WinBioLocateSensor(session, c.byref(unit))
        finally:
            timer.cancel()
            # Ensure the watchdog isn't still calling into the session at close.
            timer.join()
        if timed_out.is_set():
            return 2
        if status:
            log(f"Windows did not complete the scan: 0x{status:08X}")
            return 1
        log(f"Fingerprint touch detected on sensor unit {unit.value}.")
        return 0
    finally:
        bio.WinBioCloseSession(session)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--timeout", type=int, default=20, metavar="SECONDS",
                        help="request cancellation after 1–300 seconds (default 20)")
    args = parser.parse_args(argv)
    if not 1 <= args.timeout <= 300:
        parser.error("--timeout must be between 1 and 300 seconds")
    if os.name != "nt":
        print("This diagnostic requires Windows and a compatible fingerprint reader.",
              file=sys.stderr)
        return 1
    try:
        return run(load_winbio(), args.timeout, log=lambda msg: print(msg, flush=True))
    except OSError as exc:
        print(f"Windows biometric access failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
