"""Unit tests for password_checker.py. Run with:  python3 -m unittest -v"""
import hashlib
import string
import unittest
from unittest import mock

import password_checker as pc


class AnalyzeTests(unittest.TestCase):
    def test_common_password_is_very_weak(self):
        for pw in ("password", "123456", "qwerty", "letmein"):
            self.assertEqual(pc.analyze(pw)["score"], 0, pw)

    def test_leetspeak_variant_is_caught(self):
        self.assertTrue(pc.is_common("P@ssw0rd"))
        self.assertEqual(pc.analyze("P@ssw0rd")["score"], 0)

    def test_trailing_digits_variant_is_caught(self):
        self.assertTrue(pc.is_common("password123"))

    def test_short_password_capped(self):
        self.assertLessEqual(pc.analyze("aB3$xY")["score"], 1)

    def test_long_random_password_is_strong(self):
        self.assertGreaterEqual(pc.analyze("vK9#mQ2$xLw8@pZr4!")["score"], 3)

    def test_sequences_reduce_entropy(self):
        plain = pc.analyze("Xk3$Rm9#")["entropy_bits"]
        seq = pc.analyze("abc123XY")["entropy_bits"]
        self.assertLess(seq, plain)

    def test_repeats_detected(self):
        result = pc.analyze("aaaaaaaaaaaa")
        self.assertTrue(any("repeated" in f for f in result["feedback"]))
        self.assertLessEqual(result["score"], 1)

    def test_keyboard_walk_detected(self):
        _, issues = pc.find_patterns("qwertyuiop")
        self.assertTrue(issues)

    def test_empty_password(self):
        result = pc.analyze("")
        self.assertEqual(result["score"], 0)
        self.assertEqual(result["entropy_bits"], 0)

    def test_pool_size(self):
        self.assertEqual(pc.character_pool("abc"), 26)
        self.assertEqual(pc.character_pool("abcABC123"), 62)
        self.assertEqual(pc.character_pool("abc!"), 26 + 33)

    def test_more_length_means_more_entropy(self):
        self.assertGreater(pc.analyze("Tr7$kLp2Qm")["entropy_bits"],
                           pc.analyze("Tr7$kLp2")["entropy_bits"])


class CrackTimeTests(unittest.TestCase):
    def test_instant(self):
        self.assertEqual(pc.format_duration(0.1), "instantly")

    def test_units(self):
        self.assertEqual(pc.format_duration(120), "2 minutes")
        self.assertEqual(pc.format_duration(86400), "1 day")

    def test_century_plural(self):
        self.assertEqual(pc.format_duration(31557600 * 100 * 90), "90 centuries")

    def test_low_entropy_is_instant(self):
        self.assertEqual(pc.crack_time(10), "instantly")

    def test_huge_entropy_does_not_crash(self):
        self.assertIn("centuries", pc.crack_time(500))


class BreachTests(unittest.TestCase):
    def _fake_response(self, body):
        resp = mock.MagicMock()
        resp.read.return_value = body.encode()
        resp.__enter__.return_value = resp
        return resp

    def test_found(self):
        digest = hashlib.sha1(b"hunter2").hexdigest().upper()
        body = f"0000000000000000000000000000000000A:3\r\n{digest[5:]}:12345\r\n"
        with mock.patch("urllib.request.urlopen", return_value=self._fake_response(body)) as m:
            self.assertEqual(pc.breach_count("hunter2"), 12345)
            url = m.call_args[0][0].full_url
        # only the 5-character prefix may be sent, never the full hash
        self.assertTrue(url.endswith(digest[:5]))
        self.assertNotIn(digest[5:], url)

    def test_not_found(self):
        body = "0000000000000000000000000000000000A:3\r\n"
        with mock.patch("urllib.request.urlopen", return_value=self._fake_response(body)):
            self.assertEqual(pc.breach_count("some-unique-pw-zzz"), 0)

    def test_network_error_raises(self):
        import urllib.error
        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("offline")):
            with self.assertRaises(RuntimeError):
                pc.breach_count("x")


class GeneratorTests(unittest.TestCase):
    def test_length_and_classes(self):
        for _ in range(50):
            pw = pc.generate_password(16)
            self.assertEqual(len(pw), 16)
            self.assertTrue(any(c.islower() for c in pw))
            self.assertTrue(any(c.isupper() for c in pw))
            self.assertTrue(any(c.isdigit() for c in pw))
            self.assertTrue(any(c in string.punctuation for c in pw))

    def test_too_short_rejected(self):
        with self.assertRaises(ValueError):
            pc.generate_password(4)

    def test_passwords_differ(self):
        self.assertNotEqual(pc.generate_password(), pc.generate_password())


if __name__ == "__main__":
    unittest.main()
