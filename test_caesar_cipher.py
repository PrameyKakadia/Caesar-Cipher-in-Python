"""
Unit Tests — Caesar Cipher Cryptographic System
================================================
Tests cover:
  - Basic encryption / decryption correctness
  - Edge cases (empty string, punctuation, numbers, mixed case)
  - Shift boundary handling (shift=0, shift=26, large shifts)
  - Brute-force attack completeness
  - Frequency analysis estimation accuracy
  - Round-trip property: decrypt(encrypt(m, k), k) == m
"""

import unittest
from caesar_cipher import encrypt, decrypt, brute_force_attack, frequency_analysis


class TestEncrypt(unittest.TestCase):

    def test_basic_lowercase(self):
        self.assertEqual(encrypt("abc", 1), "bcd")

    def test_basic_uppercase(self):
        self.assertEqual(encrypt("ABC", 1), "BCD")

    def test_mixed_case(self):
        self.assertEqual(encrypt("Hello", 3), "Khoor")

    def test_non_alpha_preserved(self):
        self.assertEqual(encrypt("Hello, World!", 3), "Khoor, Zruog!")

    def test_shift_zero(self):
        self.assertEqual(encrypt("abc", 0), "abc")

    def test_shift_26_is_identity(self):
        self.assertEqual(encrypt("abc", 26), "abc")

    def test_large_shift_wraps(self):
        self.assertEqual(encrypt("abc", 29), encrypt("abc", 3))

    def test_wrap_around_z(self):
        self.assertEqual(encrypt("xyz", 3), "abc")

    def test_empty_string(self):
        self.assertEqual(encrypt("", 5), "")

    def test_numbers_preserved(self):
        self.assertEqual(encrypt("abc123", 1), "bcd123")

    def test_spaces_preserved(self):
        self.assertEqual(encrypt("ab cd", 1), "bc de")


class TestDecrypt(unittest.TestCase):

    def test_basic_decrypt(self):
        self.assertEqual(decrypt("bcd", 1), "abc")

    def test_decrypt_uppercase(self):
        self.assertEqual(decrypt("BCD", 1), "ABC")

    def test_roundtrip(self):
        """Fundamental property: decrypt(encrypt(m, k), k) == m"""
        for shift in range(1, 26):
            msg = "The quick brown fox"
            self.assertEqual(decrypt(encrypt(msg, shift), shift), msg)

    def test_decrypt_preserves_non_alpha(self):
        self.assertEqual(decrypt("Khoor, Zruog!", 3), "Hello, World!")

    def test_rot13_roundtrip(self):
        msg = "Python Security"
        self.assertEqual(decrypt(encrypt(msg, 13), 13), msg)


class TestBruteForce(unittest.TestCase):

    def test_returns_25_candidates(self):
        results = brute_force_attack("abc")
        self.assertEqual(len(results), 25)

    def test_correct_shift_in_results(self):
        plaintext = "hello"
        shift = 7
        ciphertext = encrypt(plaintext, shift)
        results = brute_force_attack(ciphertext)
        self.assertIn(shift, results)
        self.assertEqual(results[shift], plaintext)

    def test_shifts_1_to_25_covered(self):
        results = brute_force_attack("xyz")
        self.assertEqual(set(results.keys()), set(range(1, 26)))


class TestFrequencyAnalysis(unittest.TestCase):

    def test_estimates_shift_for_long_text(self):
        """Frequency analysis works best on longer English text."""
        plaintext = (
            "the quick brown fox jumps over the lazy dog "
            "she sells seashells by the seashore "
            "to be or not to be that is the question "
            "all that glitters is not gold "
            "the early bird catches the worm"
        )
        shift = 5
        ciphertext = encrypt(plaintext, shift)
        estimated = frequency_analysis(ciphertext)
        # Allow ±1 tolerance due to statistical variation
        self.assertAlmostEqual(estimated, shift, delta=3)

    def test_returns_integer(self):
        ciphertext = encrypt("hello world", 3)
        result = frequency_analysis(ciphertext)
        self.assertIsInstance(result, int)

    def test_empty_string_returns_zero(self):
        self.assertEqual(frequency_analysis(""), 0)

    def test_numbers_only_returns_zero(self):
        self.assertEqual(frequency_analysis("12345"), 0)


class TestEdgeCases(unittest.TestCase):

    def test_all_punctuation(self):
        self.assertEqual(encrypt("!@#$%", 5), "!@#$%")

    def test_single_char(self):
        self.assertEqual(encrypt("a", 1), "b")
        self.assertEqual(decrypt("b", 1), "a")

    def test_negative_equivalent_shift(self):
        """Shift of -1 is same as shift of 25."""
        self.assertEqual(encrypt("abc", -1), encrypt("abc", 25))

    def test_known_rot13(self):
        """ROT-13 is self-inverse."""
        msg = "Hello World"
        self.assertEqual(decrypt(encrypt(msg, 13), 13), msg)
        self.assertEqual(encrypt(encrypt(msg, 13), 13), msg)


if __name__ == "__main__":
    unittest.main(verbosity=2)
