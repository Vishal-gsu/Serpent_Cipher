# Serpent Cipher Project Presentation

## 1. Introduction to Serpent Cipher
**What is it?**
Serpent is a symmetric key block cipher that was a finalist in the Advanced Encryption Standard (AES) competition (where Rijndael won). It was designed by Ross Anderson, Eli Biham, and Lars Knudsen.

**Why did we choose it?**
*   **Security First:** Serpent was designed with a "security first" philosophy. It is widely considered to have a higher security margin than AES (Rijndael), meaning it is theoretically harder to break, though slightly slower.
*   **Structure:** It uses a Substitution-Permutation Network (SPN) structure, similar to AES, but with 32 rounds instead of 10-14.

## 2. Key Features (The Basics)
*   **Block Size:** 128 bits (16 bytes). It processes data in chunks of 16 characters at a time.
*   **Key Sizes:** Supports 128, 192, and 256 bits.
*   **Rounds:** 32 Rounds (AES has 10, 12, or 14). This high number of rounds makes it very secure.

## 3. How the Algorithm Works (Step-by-Step)

The encryption process involves these main steps:

### A. Initial Permutation (IP)
Before any processing, the 128-bit data block is shuffled according to a fixed table. This doesn't add security but is part of the standard definition to organize bits for the hardware optimization (bitslicing).

### B. The 32 Rounds
The data goes through 32 identical rounds. Each round consists of:
1.  **Key Mixing:** The data is XORed with a 128-bit subkey (derived from your main password).
2.  **S-Boxes (Substitution):** The data is passed through "Substitution Boxes". These are lookup tables that replace input bits with different output bits. Serpent uses 8 different S-boxes (S0 to S7), used in rotation.
    *   *Note:* In our code, we use a "Bitslice" implementation. This mimics hardware behavior in software, allowing us to compute S-boxes using logical operations (AND, OR, XOR, NOT) on 32-bit words simultaneously, which is very efficient.
3.  **Linear Transformation:** The bits are rotated and mixed together. This ensures "diffusion"—changing one bit in the input changes many bits in the output, spreading the influence across the whole block.

### C. Final Permutation (FP)
After the 32nd round, the data is shuffled again (the inverse of the Initial Permutation) to produce the final ciphertext.

## 4. Code Explanation (How we built it)

### File 1: `serpent_cipher.py` (The Brain)
This file contains the pure logic. It doesn't know about buttons or windows; it just does the math.

*   **`S0` - `S7` functions:** These are the substitution tables.
*   **`key_schedule(user_key)`:** This function takes your password (e.g., "password123") and expands it into 33 subkeys (one for each round + 1). It uses the "Golden Ratio" (phi) to ensure the keys are random-looking.
*   **`encrypt(block, key)`:**
    1.  Takes a 16-byte block.
    2.  Runs `initial_permutation`.
    3.  Loops 32 times (Key Mix -> S-Box -> Linear Transform).
    4.  Runs `final_permutation`.
    5.  Returns the encrypted bytes.
*   **`decrypt(block, key)`:** Does everything in reverse order (Inverse Permutation -> Inverse Linear Transform -> Inverse S-Box -> Inverse Key Mix).

### File 2: `gui.py` (The Face)
This file uses Python's `tkinter` library to make the window.

*   **Padding (`pad` function):** Block ciphers like Serpent *must* have input that is a multiple of 16 bytes. If you type "Hello" (5 bytes), we add 11 bytes of padding to make it 16. We use **PKCS#7 padding** (standard method).
*   **`encrypt_text` function:**
    1.  Gets text from the input box.
    2.  Pads it.
    3.  Breaks it into 16-byte chunks.
    4.  Calls `serpent_cipher.encrypt` for each chunk.
    5.  Converts the result to Hexadecimal (so it's readable) and shows it.

## 5. Project Structure
*   **`serpent_cipher.py`**: The library file. You cannot run the GUI without this.
*   **`gui.py`**: The main application file. This is what you run.

## 6. Conclusion
This project demonstrates a secure, standard implementation of the Serpent Cipher. By adding a GUI and automatic padding, we transformed a raw mathematical algorithm into a usable tool for encrypting everyday text messages.
