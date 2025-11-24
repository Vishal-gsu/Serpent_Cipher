import tkinter as tk
from tkinter import messagebox
import serpent_cipher
import binascii

def pad(data):
    # PKCS#7 padding
    block_size = 16
    padding_len = block_size - (len(data) % block_size)
    padding = bytes([padding_len] * padding_len)
    return data + padding

def unpad(data):
    # PKCS#7 unpadding
    padding_len = data[-1]
    return data[:-padding_len]

def get_key():
    key_text = key_entry.get()
    try:
        # Try to interpret as hex first if it looks like hex and is correct length
        if len(key_text) in [32, 48, 64]: # 128, 192, 256 bits in hex
            try:
                return binascii.unhexlify(key_text)
            except binascii.Error:
                pass
        
        # Otherwise treat as utf-8 string and pad/truncate
        key_bytes = key_text.encode('utf-8')
        if len(key_bytes) < 16:
            key_bytes = key_bytes.ljust(16, b'\0')
        elif len(key_bytes) > 32:
            key_bytes = key_bytes[:32]
        elif len(key_bytes) not in [16, 24, 32]:
             # Pad to next valid size
             if len(key_bytes) < 24:
                 key_bytes = key_bytes.ljust(24, b'\0')
             else:
                 key_bytes = key_bytes.ljust(32, b'\0')
        return key_bytes
    except Exception as e:
        messagebox.showerror("Error", f"Invalid Key: {e}")
        return None

def encrypt_text():
    try:
        plaintext = plaintext_entry.get("1.0", tk.END).strip()
        if not plaintext:
            messagebox.showwarning("Warning", "Please enter plaintext.")
            return

        key = get_key()
        if key is None:
            return

        plaintext_bytes = plaintext.encode('utf-8')
        padded_plaintext = pad(plaintext_bytes)
        
        ciphertext = b''
        for i in range(0, len(padded_plaintext), 16):
            block = padded_plaintext[i:i+16]
            ciphertext += serpent_cipher.encrypt(block, key)
            
        ciphertext_hex = ciphertext.hex()
        ciphertext_entry.delete("1.0", tk.END)
        ciphertext_entry.insert(tk.END, ciphertext_hex)
        
    except Exception as e:
        messagebox.showerror("Error", f"Encryption failed: {e}")

def decrypt_text():
    try:
        ciphertext_hex = ciphertext_entry.get("1.0", tk.END).strip()
        if not ciphertext_hex:
            messagebox.showwarning("Warning", "Please enter ciphertext (Hex).")
            return

        key = get_key()
        if key is None:
            return

        try:
            ciphertext = binascii.unhexlify(ciphertext_hex)
        except binascii.Error:
            messagebox.showerror("Error", "Ciphertext must be valid Hex.")
            return

        if len(ciphertext) % 16 != 0:
            messagebox.showerror("Error", "Ciphertext length must be a multiple of 16 bytes.")
            return

        decrypted_bytes = b''
        for i in range(0, len(ciphertext), 16):
            block = ciphertext[i:i+16]
            decrypted_bytes += serpent_cipher.decrypt(block, key)
            
        try:
            unpadded_plaintext = unpad(decrypted_bytes)
            plaintext = unpadded_plaintext.decode('utf-8')
        except Exception:
             # If unpadding or decoding fails, show raw bytes representation
             plaintext = f"[Raw Bytes]: {decrypted_bytes}"

        decrypted_entry.delete("1.0", tk.END)
        decrypted_entry.insert(tk.END, plaintext)

    except Exception as e:
        messagebox.showerror("Error", f"Decryption failed: {e}")

# GUI Setup
root = tk.Tk()
root.title("Serpent Cipher Implementation")
root.geometry("600x500")

# Key
tk.Label(root, text="Key (Text or Hex):").pack(pady=5)
key_entry = tk.Entry(root, width=50)
key_entry.pack(pady=5)
key_entry.insert(0, "SecretKey1234567") # Default key

# Plaintext
tk.Label(root, text="Plaintext:").pack(pady=5)
plaintext_entry = tk.Text(root, height=5, width=60)
plaintext_entry.pack(pady=5)

# Buttons
btn_frame = tk.Frame(root)
btn_frame.pack(pady=10)
tk.Button(btn_frame, text="Encrypt", command=encrypt_text, bg="#dddddd").pack(side=tk.LEFT, padx=10)
tk.Button(btn_frame, text="Decrypt", command=decrypt_text, bg="#dddddd").pack(side=tk.LEFT, padx=10)

# Ciphertext
tk.Label(root, text="Ciphertext (Hex):").pack(pady=5)
ciphertext_entry = tk.Text(root, height=5, width=60)
ciphertext_entry.pack(pady=5)

# Decrypted Text
tk.Label(root, text="Decrypted Text:").pack(pady=5)
decrypted_entry = tk.Text(root, height=5, width=60)
decrypted_entry.pack(pady=5)

root.mainloop()
