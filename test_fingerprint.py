import ctypes as c
import unittest

from fingerprint_test import U32, run


class FakeBio:
    def __init__(self, open_result=0, scan_result=0):
        self.open_result = open_result
        self.scan_result = scan_result
        self.calls = []
        self.callback_during_scan = None

    def WinBioOpenSession(self, *args):
        self.calls.append("open")
        c.cast(args[-1], c.POINTER(U32))[0] = 42
        return self.open_result

    def WinBioLocateSensor(self, session, unit):
        assert session.value == 42
        self.calls.append("scan")
        c.cast(unit, c.POINTER(U32))[0] = 17
        if self.callback_during_scan:
            self.callback_during_scan()
        return self.scan_result

    def WinBioCancel(self, session):
        assert session.value == 42
        self.calls.append("cancel")
        return 0

    def WinBioCloseSession(self, session):
        assert session.value == 42
        self.calls.append("close")
        return 0


class FingerprintTest(unittest.TestCase):
    def exercise(self, bio, trigger_deadline=False):
        lines = []

        class FakeTimer:
            def __init__(self, delay, callback):
                assert delay == 20
                if trigger_deadline:
                    bio.callback_during_scan = callback

            def start(self):
                bio.calls.append("start")

            def cancel(self):
                bio.calls.append("stop")

            def join(self):
                bio.calls.append("join")

        code = run(bio, 20, log=lines.append, timer_factory=FakeTimer)
        return code, lines

    def test_success_reports_unit_without_touching_enrollment(self):
        bio = FakeBio()
        code, lines = self.exercise(bio)
        self.assertEqual(code, 0)
        self.assertIn("sensor unit 17", lines[-1])
        self.assertEqual(bio.calls, ["open", "start", "scan", "stop", "join", "close"])

    def test_open_failure_does_not_close_invalid_session(self):
        bio = FakeBio(open_result=0x80070005)
        code, lines = self.exercise(bio)
        self.assertEqual(code, 1)
        self.assertIn("0x80070005", lines[-1])
        self.assertEqual(bio.calls, ["open"])

    def test_scan_error_still_closes_session(self):
        bio = FakeBio(scan_result=0x80004005)
        code, lines = self.exercise(bio)
        self.assertEqual(code, 1)
        self.assertIn("0x80004005", lines[-1])
        self.assertEqual(bio.calls[-2:], ["join", "close"])

    def test_timeout_cancels_then_closes_and_returns_timeout_code(self):
        bio = FakeBio()
        code, lines = self.exercise(bio, trigger_deadline=True)
        self.assertEqual(code, 2)
        self.assertIn("deadline reached", lines[-1])
        self.assertEqual(bio.calls, ["open", "start", "scan", "cancel", "stop", "join", "close"])


if __name__ == "__main__":
    unittest.main()
