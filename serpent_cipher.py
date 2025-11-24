"""
Serpent Block Cipher Implementation in Python

This module provides a pure Python implementation of the Serpent block cipher.
Serpent is a symmetric key block cipher that was a finalist in the AES competition.
It has a block size of 128 bits and supports key sizes of 128, 192, and 256 bits.

The implementation uses a bitslice approach for S-box application, which is
efficient and standard for Serpent.

Functions:
    encrypt(block, key): Encrypts a 128-bit block with the given key.
    decrypt(block, key): Decrypts a 128-bit block with the given key.
"""

def S0(x):
    return [
        3, 8, 15, 1, 10, 6, 5, 11, 14, 13, 4, 2, 7, 0, 9, 12
    ][x]

def S1(x):
    return [
        15, 12, 2, 7, 9, 0, 5, 10, 1, 11, 14, 8, 6, 13, 3, 4
    ][x]

def S2(x):
    return [
        8, 6, 7, 9, 3, 12, 10, 15, 13, 1, 14, 4, 0, 11, 5, 2
    ][x]

def S3(x):
    return [
        0, 15, 11, 8, 12, 9, 6, 3, 13, 1, 2, 4, 10, 7, 5, 14
    ][x]

def S4(x):
    return [
        1, 15, 8, 3, 12, 0, 11, 6, 2, 5, 4, 10, 9, 14, 7, 13
    ][x]

def S5(x):
    return [
        15, 5, 2, 11, 4, 10, 9, 12, 0, 3, 14, 8, 13, 6, 7, 1
    ][x]

def S6(x):
    return [
        7, 2, 12, 5, 8, 4, 6, 11, 14, 9, 1, 15, 13, 3, 10, 0
    ][x]

def S7(x):
    return [
        1, 13, 15, 0, 14, 8, 2, 11, 7, 4, 12, 10, 9, 3, 5, 6
    ][x]

def S0_inv(x):
    return [
        13, 3, 11, 0, 10, 6, 5, 12, 1, 14, 4, 7, 15, 9, 8, 2
    ][x]

def S1_inv(x):
    return [
        5, 8, 2, 14, 15, 6, 12, 3, 11, 4, 7, 9, 1, 13, 10, 0
    ][x]

def S2_inv(x):
    return [
        12, 9, 15, 4, 11, 14, 1, 2, 0, 3, 6, 13, 5, 8, 10, 7
    ][x]

def S3_inv(x):
    return [
        0, 9, 10, 7, 11, 14, 6, 13, 3, 5, 12, 2, 4, 8, 15, 1
    ][x]

def S4_inv(x):
    return [
        5, 0, 8, 3, 10, 9, 7, 14, 2, 12, 11, 6, 4, 15, 13, 1
    ][x]

def S5_inv(x):
    return [
        8, 15, 2, 9, 4, 1, 13, 14, 11, 6, 5, 3, 7, 12, 10, 0
    ][x]

def S6_inv(x):
    return [
        15, 10, 1, 13, 5, 3, 6, 0, 4, 9, 14, 7, 2, 12, 8, 11
    ][x]

def S7_inv(x):
    return [
        3, 0, 6, 13, 9, 14, 15, 8, 5, 12, 11, 7, 10, 1, 4, 2
    ][x]

S_BOXES = [S0, S1, S2, S3, S4, S5, S6, S7]
S_BOXES_INV = [S0_inv, S1_inv, S2_inv, S3_inv, S4_inv, S5_inv, S6_inv, S7_inv]

def initial_permutation(x0, x1, x2, x3):
    """
    Initial Permutation (IP)
    Permutes the 128-bit block (4 32-bit words) according to the Serpent specification.
    This permutation prepares the data for the bitslice S-box application.
    """
    x = [x0, x1, x2, x3]
    y = [0, 0, 0, 0]
    for i in range(32):
        src_word = i % 4
        src_bit_base = i // 4
        for w in range(4):
            # y[w] bit i comes from x[src_word] bit (8*w + src_bit_base)
            bit = (x[src_word] >> (8*w + src_bit_base)) & 1
            y[w] |= bit << i
    return y[0], y[1], y[2], y[3]

def final_permutation(x0, x1, x2, x3):
    """
    Final Permutation (FP)
    Inverse of the Initial Permutation.
    """
    x = [x0, x1, x2, x3]
    y = [0, 0, 0, 0]
    for i in range(32):
        src_word = i // 8
        src_bit_base = 4 * (i % 8)
        for w in range(4):
            # y[w] bit i comes from x[src_word] bit (src_bit_base + w)
            bit = (x[src_word] >> (src_bit_base + w)) & 1
            y[w] |= bit << i
    return y[0], y[1], y[2], y[3]

def rotate_left(val, r_bits, max_bits=32):
    return ((val << r_bits) & (2**max_bits - 1)) | (val >> (max_bits - r_bits))

def rotate_right(val, r_bits, max_bits=32):
    return ((val >> r_bits) | (val << (max_bits - r_bits))) & (2**max_bits - 1)

def linear_transform(x0, x1, x2, x3):
    x0 = rotate_left(x0, 13)
    x2 = rotate_left(x2, 3)
    x1 = x1 ^ x0 ^ x2
    x3 = x3 ^ x2 ^ ((x0 << 3) & 0xFFFFFFFF)
    x1 = rotate_left(x1, 1)
    x3 = rotate_left(x3, 7)
    x0 = x0 ^ x1 ^ x3
    x2 = x2 ^ x3 ^ ((x1 << 7) & 0xFFFFFFFF)
    x0 = rotate_left(x0, 5)
    x2 = rotate_left(x2, 22)
    return x0, x1, x2, x3

def inverse_linear_transform(x0, x1, x2, x3):
    x2 = rotate_right(x2, 22)
    x0 = rotate_right(x0, 5)
    x2 = x2 ^ x3 ^ ((x1 << 7) & 0xFFFFFFFF)
    x0 = x0 ^ x1 ^ x3
    x3 = rotate_right(x3, 7)
    x1 = rotate_right(x1, 1)
    x3 = x3 ^ x2 ^ ((x0 << 3) & 0xFFFFFFFF)
    x1 = x1 ^ x0 ^ x2
    x2 = rotate_right(x2, 3)
    x0 = rotate_right(x0, 13)
    return x0, x1, x2, x3

def key_schedule(user_key):
    # user_key is a byte string of length 16, 24, or 32 (128, 192, 256 bits)
    # We pad it to 256 bits if necessary
    if len(user_key) < 32:
        user_key += b'\x01'
        while len(user_key) < 32:
            user_key += b'\x00'
    
    # Convert to 8 32-bit words
    w = []
    for i in range(8):
        w.append(int.from_bytes(user_key[i*4:(i+1)*4], byteorder='little'))
        
    # Expand to 132 words
    for i in range(8, 132):
        # w[i] = (w[i-8] ^ w[i-5] ^ w[i-3] ^ w[i-1] ^ phi ^ i) <<< 11
        # phi = 0x9e3779b9
        val = w[i-8] ^ w[i-5] ^ w[i-3] ^ w[i-1] ^ 0x9e3779b9 ^ (i-8)
        w.append(rotate_left(val, 11))
    
    # Create subkeys
    k = []
    for i in range(33): # 33 subkeys for 32 rounds + 1
        s_box_idx = (32 + 3 - i) % 8
        s_box = S_BOXES[s_box_idx]
        
        # The S-box is applied in bitslice mode.
        # Input: 4 words w0, w1, w2, w3
        # Output: 4 words k0, k1, k2, k3
        
        w0 = w[4*i]
        w1 = w[4*i+1]
        w2 = w[4*i+2]
        w3 = w[4*i+3]
        
        k0 = 0
        k1 = 0
        k2 = 0
        k3 = 0
        
        for bit in range(32):
            val = ((w0 >> bit) & 1) | (((w1 >> bit) & 1) << 1) | (((w2 >> bit) & 1) << 2) | (((w3 >> bit) & 1) << 3)
            out_val = s_box(val)
            
            k0 |= (out_val & 1) << bit
            k1 |= ((out_val >> 1) & 1) << bit
            k2 |= ((out_val >> 2) & 1) << bit
            k3 |= ((out_val >> 3) & 1) << bit
            
        k.append((k0, k1, k2, k3))
        
    return k

def encrypt(block, user_key):
    # block is 16 bytes (128 bits)
    # user_key is 16, 24, or 32 bytes
    
    # Convert block to 4 32-bit words
    b0 = int.from_bytes(block[0:4], byteorder='little')
    b1 = int.from_bytes(block[4:8], byteorder='little')
    b2 = int.from_bytes(block[8:12], byteorder='little')
    b3 = int.from_bytes(block[12:16], byteorder='little')
    
    # Initial Permutation
    b0, b1, b2, b3 = initial_permutation(b0, b1, b2, b3)

    keys = key_schedule(user_key)
    
    # 32 Rounds
    for i in range(32):
        # Key Mixing
        k0, k1, k2, k3 = keys[i]
        b0 ^= k0
        b1 ^= k1
        b2 ^= k2
        b3 ^= k3
        
        # S-Box
        s_box_idx = i % 8
        s_box = S_BOXES[s_box_idx]
        
        # Bitslice S-box application
        nb0, nb1, nb2, nb3 = 0, 0, 0, 0
        for bit in range(32):
            val = ((b0 >> bit) & 1) | (((b1 >> bit) & 1) << 1) | (((b2 >> bit) & 1) << 2) | (((b3 >> bit) & 1) << 3)
            out_val = s_box(val)
            nb0 |= (out_val & 1) << bit
            nb1 |= ((out_val >> 1) & 1) << bit
            nb2 |= ((out_val >> 2) & 1) << bit
            nb3 |= ((out_val >> 3) & 1) << bit
        b0, b1, b2, b3 = nb0, nb1, nb2, nb3
        
        # Linear Transform (except last round)
        if i < 31:
            b0, b1, b2, b3 = linear_transform(b0, b1, b2, b3)
            
    # Final Key Mixing (Round 32)
    k0, k1, k2, k3 = keys[32]
    b0 ^= k0
    b1 ^= k1
    b2 ^= k2
    b3 ^= k3
    
    # Final Permutation
    b0, b1, b2, b3 = final_permutation(b0, b1, b2, b3)

    res = b''
    res += b0.to_bytes(4, byteorder='little')
    res += b1.to_bytes(4, byteorder='little')
    res += b2.to_bytes(4, byteorder='little')
    res += b3.to_bytes(4, byteorder='little')
    return res

def decrypt(block, user_key):
    # block is 16 bytes
    b0 = int.from_bytes(block[0:4], byteorder='little')
    b1 = int.from_bytes(block[4:8], byteorder='little')
    b2 = int.from_bytes(block[8:12], byteorder='little')
    b3 = int.from_bytes(block[12:16], byteorder='little')
    
    # Initial Permutation (which is FP inverse, but since we are decrypting, we apply IP to the ciphertext? No.)
    # Decryption: Plain = IP_inv( Rounds_inv( FP_inv( Cipher ) ) )
    # Since FP = IP_inv, FP_inv = IP.
    # So we apply IP to Cipher.
    b0, b1, b2, b3 = initial_permutation(b0, b1, b2, b3)

    keys = key_schedule(user_key)
    
    # Undo Final Key Mixing
    k0, k1, k2, k3 = keys[32]
    b0 ^= k0
    b1 ^= k1
    b2 ^= k2
    b3 ^= k3
    
    # 32 Rounds in reverse
    for i in range(31, -1, -1):
        # Inverse Linear Transform (except last round which is first here)
        if i < 31:
            b0, b1, b2, b3 = inverse_linear_transform(b0, b1, b2, b3)
            
        # Inverse S-Box
        s_box_idx = i % 8
        s_box = S_BOXES_INV[s_box_idx]
        
        nb0, nb1, nb2, nb3 = 0, 0, 0, 0
        for bit in range(32):
            val = ((b0 >> bit) & 1) | (((b1 >> bit) & 1) << 1) | (((b2 >> bit) & 1) << 2) | (((b3 >> bit) & 1) << 3)
            out_val = s_box(val)
            nb0 |= (out_val & 1) << bit
            nb1 |= ((out_val >> 1) & 1) << bit
            nb2 |= ((out_val >> 2) & 1) << bit
            nb3 |= ((out_val >> 3) & 1) << bit
        b0, b1, b2, b3 = nb0, nb1, nb2, nb3
        
        # Inverse Key Mixing
        k0, k1, k2, k3 = keys[i]
        b0 ^= k0
        b1 ^= k1
        b2 ^= k2
        b3 ^= k3

    # Final Permutation (which is IP inverse, i.e. FP)
    b0, b1, b2, b3 = final_permutation(b0, b1, b2, b3)

    res = b''
    res += b0.to_bytes(4, byteorder='little')
    res += b1.to_bytes(4, byteorder='little')
    res += b2.to_bytes(4, byteorder='little')
    res += b3.to_bytes(4, byteorder='little')
    return res

if __name__ == "__main__":
    # Test vector
    # Key: 00000000000000000000000000000000 (128 bits)
    # Plaintext: 00000000000000000000000000000000
    
    key = b'\x00' * 16
    plaintext = b'\x00' * 16
    
    print(f"Key: {key.hex()}")
    print(f"Plaintext: {plaintext.hex()}")
    
    ciphertext = encrypt(plaintext, key)
    print(f"Ciphertext: {ciphertext.hex()}")
    
    decrypted = decrypt(ciphertext, key)
    print(f"Decrypted: {decrypted.hex()}")
    
    assert decrypted == plaintext
    print("Decryption successful.")
