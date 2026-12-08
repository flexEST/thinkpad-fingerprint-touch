import ctypes as c
import unittest

from fingerprint_identify import BAD_CAPTURE, UNKNOWN_ID, Identity, U32, identify


class FakeTimer:
    def __init__(self, seconds, callback):
        self.daemon = False
    def start(self):
        pass
    def cancel(self):
        pass
    def join(self):
        pass


class ImmediateTimeout(FakeTimer):
    def __init__(self, seconds, callback):
        super().__init__(seconds, callback)
        self.callback = callback
    def start(self):
        self.callback()


class FakeBio:
    def __init__(self, result=0, finger=2):
        self.events = []
        self.result = result
        self.finger = finger

    def WinBioOpenSession(self, factor, pool, flags, units, count, database, session):
        assert (factor, pool, flags, units, count, database) == (8, 1, 0, None, 0, None)
        c.cast(session, c.POINTER(U32))[0] = 10
        return 0

    def WinBioIdentify(self, session, unit, identity, subtype, reject):
        assert session.value == 10
        self.events.append("identify")
        c.cast(unit, c.POINTER(U32))[0] = 42
        c.cast(subtype, c.POINTER(c.c_ubyte))[0] = self.finger
        c.cast(reject, c.POINTER(U32))[0] = 7
        sid = c.cast(identity, c.POINTER(Identity)).contents.value.account_sid
        sid.size = 68
        sid.data[0] = 255
        return self.result

    def WinBioCancel(self, session):
        self.events.append("cancel")
        return 0

    def WinBioCloseSession(self, session):
        self.events.append("close")
        return 0


class IdentifyTests(unittest.TestCase):
    def status(self, result=0, finger=2, timer=FakeTimer):
        bio, messages = FakeBio(result, finger), []
        code = identify(bio, 20, log=messages.append, timer_factory=timer)
        return code, messages[-1], bio.events

    def test_expected_ctypes_layout(self):
        self.assertEqual(c.sizeof(Identity), 76)
        self.assertEqual(Identity.value.offset, 4)

    def test_reports_enrolled_finger_and_reader_without_account_identifier(self):
        code, message, events = self.status()
        self.assertEqual(code, 0)
        self.assertEqual(message, "Enrolled fingerprint matched: right index; reader 42.")
        self.assertEqual(events, ["identify", "close"])

    def test_missing_finger_label_is_not_guessed(self):
        code, message, _ = self.status(finger=255)
        self.assertEqual(code, 0)
        self.assertIn("finger label unavailable", message)

    def test_no_match_is_distinct_from_bad_capture(self):
        self.assertEqual(self.status(UNKNOWN_ID)[0], 3)
        self.assertEqual(self.status(BAD_CAPTURE)[0], 4)

    def test_timeout_does_not_report_match(self):
        code, message, events = self.status(timer=ImmediateTimeout)
        self.assertEqual(code, 2)
        self.assertIn("timed out", message)
        self.assertEqual(events, ["cancel", "identify", "close"])

    def test_windows_error_is_not_a_nonmatching_fingerprint(self):
        code, message, events = self.status(0x80070005)
        self.assertEqual(code, 1)
        self.assertIn("0x80070005", message)
        self.assertEqual(events, ["identify", "close"])
