"""
Unit tests for the S-DES implementation.

Run with:
    python -m unittest test_sdes.py
or simply:
    python test_sdes.py
"""

import unittest
from sdes import (
    permute, left_shift, xor_bits, lookup_sbox,
    generate_subkeys, feistel_function, sdes_process,
    to_bit_list, to_bit_string,
    S0, S1, P10, P8, IP, IP_INV, E_P, P4,
)


class TestHelperFunctions(unittest.TestCase):

    def test_permute(self):
        # P4 = [2, 4, 3, 1] applied to [a, b, c, d] -> [b, d, c, a]
        self.assertEqual(permute([1, 0, 1, 1], P4), [0, 1, 1, 1])

    def test_left_shift(self):
        self.assertEqual(left_shift([1, 1, 0, 1, 0], 1), [1, 0, 1, 0, 1])
        self.assertEqual(left_shift([1, 1, 0, 1, 0], 2), [0, 1, 0, 1, 1])

    def test_xor_bits(self):
        self.assertEqual(xor_bits([1, 0, 1, 1], [0, 0, 1, 1]), [1, 0, 0, 0])

    def test_lookup_sbox(self):
        # bits = [1,0,1,1] -> row = b0,b3 = 1,1 = 3 ; col = b1,b2 = 0,1 = 1
        # S0[3][1] = 1 -> binary '01'
        self.assertEqual(lookup_sbox([1, 0, 1, 1], S0), [0, 1])

    def test_bit_string_roundtrip(self):
        bits = to_bit_list("10110010")
        self.assertEqual(to_bit_string(bits), "10110010")


class TestKeySchedule(unittest.TestCase):

    def test_known_subkeys(self):
        # Textbook example (Stallings, S-DES appendix): key = 1010000010
        key = to_bit_list("1010000010")
        k1, k2 = generate_subkeys(key)
        self.assertEqual(to_bit_string(k1), "10100100")
        self.assertEqual(to_bit_string(k2), "01000011")


class TestEncryptDecrypt(unittest.TestCase):

    def setUp(self):
        self.key = to_bit_list("1010000010")
        self.k1, self.k2 = generate_subkeys(self.key)

    def test_known_ciphertext(self):
        # Textbook example: plaintext 10111101 -> ciphertext 01110111
        plaintext = to_bit_list("10111101")
        ciphertext = sdes_process(plaintext, self.k1, self.k2, mode='encrypt')
        self.assertEqual(to_bit_string(ciphertext), "01110111")

    def test_round_trip_known_vector(self):
        plaintext = to_bit_list("10111101")
        ciphertext = sdes_process(plaintext, self.k1, self.k2, mode='encrypt')
        decrypted = sdes_process(ciphertext, self.k1, self.k2, mode='decrypt')
        self.assertEqual(to_bit_string(decrypted), "10111101")

    def test_round_trip_all_8bit_blocks(self):
        """Every possible 8-bit plaintext should round-trip correctly."""
        for n in range(256):
            plaintext_str = format(n, '08b')
            plaintext = to_bit_list(plaintext_str)
            ciphertext = sdes_process(plaintext, self.k1, self.k2, mode='encrypt')
            decrypted = sdes_process(ciphertext, self.k1, self.k2, mode='decrypt')
            self.assertEqual(
                to_bit_string(decrypted), plaintext_str,
                f"Round trip failed for plaintext {plaintext_str}"
            )

    def test_round_trip_multiple_keys(self):
        """Round trip should hold for a range of different 10-bit keys."""
        sample_keys = ["1010000010", "0000000000", "1111111111", "0110101011", "1001100110"]
        plaintext = to_bit_list("11001010")
        for key_str in sample_keys:
            key = to_bit_list(key_str)
            k1, k2 = generate_subkeys(key)
            ciphertext = sdes_process(plaintext, k1, k2, mode='encrypt')
            decrypted = sdes_process(ciphertext, k1, k2, mode='decrypt')
            self.assertEqual(to_bit_string(decrypted), "11001010", f"Failed for key {key_str}")


if __name__ == "__main__":
    unittest.main()
