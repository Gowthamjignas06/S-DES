"""
S-DES (Simplified Data Encryption Standard) Implementation

A from-scratch implementation of S-DES, a simplified version of the DES
algorithm designed for teaching the core concepts of symmetric-key block
ciphers: key scheduling, Feistel structure, permutations, expansion, and
S-box substitution.

S-DES operates on:
    - 10-bit master key  -> two 8-bit subkeys (K1, K2)
    - 8-bit plaintext/ciphertext blocks
    - 2 Feistel rounds
"""

# --- 1. PERMUTATION AND SUBSTITUTION TABLES ---

# Key Generation Permutations
P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]   # 10-bit key -> 10 bits (reordered)
P8 = [6, 3, 7, 4, 8, 5, 10, 9]          # 10 bits -> 8-bit subkey

# Encryption/Decryption Permutations and Functions
IP = [2, 6, 3, 1, 4, 8, 5, 7]            # Initial Permutation (8-bit)
IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]        # Inverse Initial Permutation (8-bit)
E_P = [4, 1, 2, 3, 2, 3, 4, 1]           # Expansion/Permutation (4-bit -> 8-bit)
P4 = [2, 4, 3, 1]                        # Final Permutation in Feistel Function (4-bit)

# S-Boxes (Substitution Boxes)
S0 = [
    [1, 0, 3, 2],
    [3, 2, 1, 0],
    [0, 2, 1, 3],
    [3, 1, 3, 2]
]

S1 = [
    [0, 1, 2, 3],
    [2, 0, 1, 3],
    [3, 0, 1, 0],
    [2, 1, 0, 3]
]


# --- 2. HELPER FUNCTIONS ---

def permute(input_bits, p_table):
    """Applies a permutation based on the provided table."""
    output_bits = [0] * len(p_table)
    for i, idx in enumerate(p_table):
        # Python uses 0-based indexing, so subtract 1 from the 1-based table indices
        output_bits[i] = input_bits[idx - 1]
    return output_bits


def left_shift(bits, num_shifts):
    """Performs a circular left shift on a list of bits."""
    # S-DES shifts are applied to the 5-bit halves
    return bits[num_shifts:] + bits[:num_shifts]


def xor_bits(bits1, bits2):
    """Performs bitwise XOR on two lists of bits."""
    return [b1 ^ b2 for b1, b2 in zip(bits1, bits2)]


def lookup_sbox(bits, sbox):
    """Looks up the 4-bit input (row and col) in the 4x4 S-box."""
    # Input is 4 bits: [b0, b1, b2, b3]
    # Row index is determined by bits [b0, b3]
    # Column index is determined by bits [b1, b2]
    row_bits = [bits[0], bits[3]]
    col_bits = [bits[1], bits[2]]

    # Convert binary lists to integer index
    row = row_bits[0] * 2 + row_bits[1]
    col = col_bits[0] * 2 + col_bits[1]

    # Get the 2-bit result from the S-box (integer value)
    value = sbox[row][col]

    # Convert integer value (0-3) back to a 2-bit binary list
    return [(value >> 1) & 1, value & 1]


# --- 3. KEY GENERATION (KEY SCHEDULE) ---

def generate_subkeys(key_10bit):
    """
    Generates the two 8-bit subkeys (K1 and K2) from the 10-bit master key.
    """
    # 1. P10 Permutation
    p10_output = permute(key_10bit, P10)
    L_p10 = p10_output[:5]
    R_p10 = p10_output[5:]

    # --- K1 Generation ---
    # 2a. LS-1 (Left Shift 1)
    L_ls1 = left_shift(L_p10, 1)
    R_ls1 = left_shift(R_p10, 1)
    k1_input = L_ls1 + R_ls1

    # 3a. P8 Permutation -> K1
    k1 = permute(k1_input, P8)

    # --- K2 Generation ---
    # 2b. LS-2 (Left Shift 2 on LS-1 results)
    L_ls2 = left_shift(L_ls1, 2)
    R_ls2 = left_shift(R_ls1, 2)
    k2_input = L_ls2 + R_ls2

    # 3b. P8 Permutation -> K2
    k2 = permute(k2_input, P8)

    return k1, k2


# --- 4. FEISTEL FUNCTION f_k ---

def feistel_function(r_input, subkey):
    """
    The core non-linear function f(R, K).
    Input: 4-bit R half, 8-bit subkey. Output: 4 bits.
    """
    # 1. Expansion/Permutation (E/P): 4 bits -> 8 bits
    expanded_r = permute(r_input, E_P)

    # 2. XOR with Subkey
    xor_output = xor_bits(expanded_r, subkey)

    # 3. S-Box Substitution
    # Split 8 bits into two 4-bit halves: L_xor (4 bits) and R_xor (4 bits)
    L_xor = xor_output[:4]
    R_xor = xor_output[4:]

    # Pass through S0 and S1
    s0_output = lookup_sbox(L_xor, S0)  # 2 bits
    s1_output = lookup_sbox(R_xor, S1)  # 2 bits
    s_box_output = s0_output + s1_output  # 4 bits

    # 4. P4 Permutation
    p4_output = permute(s_box_output, P4)

    return p4_output


# --- 5. ENCRYPTION/DECRYPTION PROCESS ---

def sdes_process(input_8bit, k1, k2, mode='encrypt'):
    """
    Performs the 2-round S-DES encryption or decryption.

    Encryption is the composition: IP_INV o f(K2) o SW o f(K1) o IP
    Decryption inverts this same composition (using the same K1, K2 -- NOT
    simply re-running encryption with the keys swapped, since the Feistel
    function f is applied to a different half during inversion).
    """
    if mode not in ('encrypt', 'decrypt'):
        raise ValueError("Mode must be 'encrypt' or 'decrypt'")

    # 1. Initial Permutation (IP)
    ip_output = permute(input_8bit, IP)
    L, R = ip_output[:4], ip_output[4:]

    if mode == 'encrypt':
        # --- Round 1 (K1) ---
        f1 = feistel_function(R, k1)
        L1, R1 = R, xor_bits(L, f1)

        # --- Swap (SW) ---
        Ls, Rs = R1, L1

        # --- Round 2 (K2) ---
        f2 = feistel_function(Rs, k2)
        L2, R2 = Rs, xor_bits(Ls, f2)

        final_combined = L2 + R2

    else:  # decrypt -- invert the composition above
        # Input (L, R) corresponds to (L2, R2) from encryption.
        L2, R2 = L, R

        # --- Undo Round 2 (K2): recover (Ls, Rs) ---
        Rs = L2
        Ls = xor_bits(R2, feistel_function(L2, k2))

        # --- Undo Swap: recover (L1, R1) ---
        L1, R1 = Rs, Ls

        # --- Undo Round 1 (K1): recover (L0, R0) ---
        R0 = L1
        L0 = xor_bits(R1, feistel_function(L1, k1))

        final_combined = L0 + R0

    # 2. Inverse Initial Permutation (IP_INV)
    output_8bit = permute(final_combined, IP_INV)

    return output_8bit


# --- 6. STRING <-> BIT LIST CONVERSIONS ---

def to_bit_list(text):
    """Converts a binary string (e.g., '10101010') to a list of integers [1, 0, 1, 0, 1, 0, 1, 0]."""
    return [int(b) for b in text]


def to_bit_string(bit_list):
    """Converts a list of integers back to a binary string."""
    return "".join(map(str, bit_list))


# --- 7. DEMONSTRATION ---

def main():
    # Example Key (10-bit) and Plaintext (8-bit)
    MASTER_KEY_STR = "1010000010"
    PLAINTEXT_STR = "10111101"

    # Convert strings to bit lists for processing
    master_key = to_bit_list(MASTER_KEY_STR)
    plaintext = to_bit_list(PLAINTEXT_STR)

    # 1. Key Generation
    k1, k2 = generate_subkeys(master_key)

    print("--- S-DES Demonstration ---")
    print(f"Master Key (10-bit): {MASTER_KEY_STR}")
    print(f"Subkey K1 (8-bit):   {to_bit_string(k1)}")
    print(f"Subkey K2 (8-bit):   {to_bit_string(k2)}")
    print("-" * 25)

    # 2. Encryption
    print(f"Plaintext (8-bit):   {PLAINTEXT_STR}")
    ciphertext_list = sdes_process(plaintext, k1, k2, mode='encrypt')
    ciphertext_str = to_bit_string(ciphertext_list)
    print(f"Ciphertext (8-bit):  {ciphertext_str}")
    print("-" * 25)

    # 3. Decryption (same K1, K2; inversion handled internally for 'decrypt' mode)
    decrypted_list = sdes_process(ciphertext_list, k1, k2, mode='decrypt')
    decrypted_str = to_bit_string(decrypted_list)
    print(f"Decrypted (8-bit):   {decrypted_str}")

    # Verification
    print()
    if decrypted_str == PLAINTEXT_STR:
        print("Verification: SUCCESS (Decrypted text matches original plaintext).")
    else:
        print("Verification: FAILED.")


if __name__ == "__main__":
    main()
