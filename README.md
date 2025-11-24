# Serpent Cipher Implementation with GUI

This project implements the Serpent block cipher in Python and provides a Graphical User Interface (GUI) for easy usage.

## Files

- `serpent_cipher.py`: The core implementation of the Serpent algorithm (Encryption, Decryption, Key Schedule, S-Boxes).
- `gui.py`: A Tkinter-based GUI that allows users to encrypt and decrypt text using the Serpent cipher.

## Prerequisites

- Python 3.x
- `tkinter` (usually included with Python)

## How to Run

1.  Open a terminal or command prompt.
2.  Navigate to the directory containing the files.
3.  Run the GUI application:

    ```bash
    python gui.py
    ```

## Usage

1.  **Key**: Enter a key. You can enter a text string (which will be padded/truncated to 128/192/256 bits) or a Hex string (32, 48, or 64 hex characters).
2.  **Plaintext**: Enter the text you want to encrypt.
3.  **Encrypt**: Click the "Encrypt" button. The ciphertext will appear in the "Ciphertext (Hex)" box.
4.  **Decrypt**: To decrypt, ensure the "Ciphertext (Hex)" box contains the valid hex string and the Key is the same as used for encryption. Click "Decrypt". The result will appear in "Decrypted Text".

## Implementation Details

- The implementation supports 128-bit block size.
- It supports 128, 192, and 256-bit keys.
- It uses PKCS#7 padding to handle plaintext of arbitrary length.
- The core algorithm uses a bitslice approach for S-box application.
