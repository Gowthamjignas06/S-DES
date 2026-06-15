# S-DES (Simplified Data Encryption Standard) — Python Implementation

A from-scratch Python implementation of **S-DES**, a simplified educational version of the DES block cipher, built as part of a Cryptography & Network Security course assignment.

## Overview

S-DES is a teaching cipher introduced by Edward Schaefer that mirrors the structure of DES at a much smaller scale, making it feasible to trace every bit by hand while still illustrating the core ideas behind modern symmetric-key block ciphers:

- A **10-bit master key** is expanded into two **8-bit round subkeys** (K1, K2) via permutation (P10, P8) and circular left shifts.
- An **8-bit plaintext block** passes through:
  - Initial Permutation (IP)
  - Two **Feistel rounds**, each consisting of:
    - Expansion/Permutation (E/P): 4 bits → 8 bits
    - XOR with the round subkey
    - Substitution via two 4×4 **S-boxes** (S0, S1)
    - Permutation (P4)
  - A **swap (SW)** of the left/right halves between the two rounds
  - Inverse Initial Permutation (IP⁻¹) to produce the ciphertext

Decryption uses the **same two subkeys** but inverts each step of the encryption pipeline in reverse order — it is **not** simply "encryption with K1 and K2 swapped," since the Feistel function is applied to a different half of the block during inversion. This implementation handles that inversion explicitly.

## Example

```
Master Key (10-bit): 1010000010
Subkey K1 (8-bit):   10100100
Subkey K2 (8-bit):   01000011
-------------------------
Plaintext (8-bit):   10111101
Ciphertext (8-bit):  01110111
-------------------------
Decrypted (8-bit):   10111101

Verification: SUCCESS (Decrypted text matches original plaintext).
```

This matches the standard textbook test vector for S-DES (Stallings, *Cryptography and Network Security*, Appendix on Simplified DES).

## Project Structure

```
.
├── sdes.py        # Core S-DES implementation (key schedule, Feistel rounds, encrypt/decrypt)
├── test_sdes.py   # Unit tests, including an exhaustive round-trip check over all 256 plaintext blocks
├── requirements.txt
└── README.md
```

## Getting Started

This implementation uses only the Python standard library — no external dependencies.

### Run the demo
```bash
python sdes.py
```

### Run the tests
```bash
python -m unittest test_sdes.py -v
```

The test suite verifies:
- Each helper function (permutation, left shift, XOR, S-box lookup) against hand-traceable examples
- The key schedule against the standard textbook test vector
- Encryption against the standard textbook ciphertext
- Encrypt → decrypt round trips for **all 256 possible 8-bit plaintext blocks** and several different keys

## Algorithm Reference

| Component | Description |
|---|---|
| P10 | Initial 10-bit key permutation |
| P8 | 10→8 bit permutation producing each subkey |
| Left Shifts | LS-1 (shift by 1) for K1, LS-2 (cumulative shift by 3) for K2 |
| IP / IP⁻¹ | Initial permutation and its inverse on the 8-bit data block |
| E/P | Expansion permutation: 4-bit half → 8 bits |
| S0, S1 | 4×4 substitution boxes (2-bit output each) |
| P4 | Final 4-bit permutation inside the Feistel function |
| SW | Swap of left/right halves between rounds |

## Notes

S-DES is intentionally **insecure** — its tiny key and block sizes make it trivial to brute-force. It exists purely to teach the structural concepts (Feistel networks, key schedules, substitution-permutation networks) that underpin real ciphers like DES and AES.

## License

MIT — see [LICENSE](LICENSE).
