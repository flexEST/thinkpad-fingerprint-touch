"""Identify a previously enrolled fingerprint using Windows Biometric Framework."""
import argparse
import ctypes as c
import os
import sys
import threading

from fingerprint_test import (
    U32, WINBIO_TYPE_FINGERPRINT, WINBIO_POOL_SYSTEM, WINBIO_FLAG_DEFAULT,
    load_winbio,
)

UNKNOWN_ID = 0x80098003
BAD_CAPTURE = 0x80098008
FINGERS = {
    1: "right thumb", 2: "right index", 3: "right middle",
    4: "right ring", 5: "right little", 6: "left thumb",
    7: "left index", 8: "left middle", 9: "left ring", 10: "left little",
    13: "right four fingers", 14: "left four fingers",
}


class AccountSid(c.Structure):
    _fields_ = [("size", U32), ("data", c.c_ubyte * 68)]


class IdentityValue(c.Union):
    _fields_ = [("null_value", U32), ("wildcard", U32),
                ("template_guid", c.c_ubyte * 16), ("account_sid", AccountSid)]


class Identity(c.Structure):
    _fields_ = [("type", U32), ("value", IdentityValue)]


def load_identification():
    bio = load_winbio()
    bio.WinBioIdentify.argtypes = [
        U32, c.POINTER(U32), c.POINTER(Identity), c.POINTER(c.c_ubyte),
        c.POINTER(U32),
    ]
    bio.WinBioIdentify.restype = U32
    return bio


def identify(bio, timeout, *, log=print, timer_factory=threading.Timer):
    session, unit, reject = U32(), U32(), U32()
    identity, subtype = Identity(), c.c_ubyte()
    status = bio.WinBioOpenSession(
        WINBIO_TYPE_FINGERPRINT, WINBIO_POOL_SYSTEM, WINBIO_FLAG_DEFAULT,
        None, 0, None, c.byref(session)
    )
    if status:
        log(f"Could not open biometric session: 0x{status:08X}")
        return 1
    expired = threading.Event()

    def cancel():
        expired.set()
        bio.WinBioCancel(session)

    try:
        log("Keep this terminal focused and touch the fingerprint reader.")
        timer = timer_factory(timeout, cancel)
        timer.daemon = True
        timer.start()
        try:
            status = bio.WinBioIdentify(
                session, c.byref(unit), c.byref(identity), c.byref(subtype),
                c.byref(reject)
            )
        finally:
            c.memset(c.byref(identity), 0, c.sizeof(identity))
            timer.cancel()
            timer.join()
        if expired.is_set():
            log("Fingerprint scan timed out.")
            return 2
        if status == UNKNOWN_ID:
            log("No match in the Windows fingerprint database.")
            return 3
        if status == BAD_CAPTURE:
            log(f"Windows could not use this scan (detail: 0x{reject.value:08X}). Try again.")
            return 4
        if status:
            log(f"Windows could not identify the fingerprint: 0x{status:08X}")
            return 1
        label = FINGERS.get(subtype.value, f"finger label unavailable (code {subtype.value})")
        log(f"Enrolled fingerprint matched: {label}; reader {unit.value}.")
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
        print("Fingerprint identification requires Windows.", file=sys.stderr)
        return 1
    try:
        return identify(load_identification(), args.timeout,
                        log=lambda message: print(message, flush=True))
    except OSError as exc:
        print(f"Windows biometric access failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
