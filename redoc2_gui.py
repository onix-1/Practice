import tkinter as tk
from tkinter import scrolledtext
import struct

S_BOX = [
    0x03, 0x08, 0x0F, 0x01, 0x0A, 0x06, 0x05, 0x0B,
    0x0E, 0x0D, 0x04, 0x02, 0x0C, 0x07, 0x09, 0x00
]

INV_S_BOX = [0] * 16
for i, val in enumerate(S_BOX):
    INV_S_BOX[val] = i

def permute_block(block):
    perm = [8, 0, 9, 1, 2, 7, 3, 4, 5, 6]
    return bytes(block[p] for p in perm)

def inv_permute_block(block):
    inv_perm = [1, 3, 4, 6, 7, 8, 9, 5, 0, 2]
    return bytes(block[p] for p in inv_perm)

def xor_with_key(block, key_bytes, start_idx):
    result = bytearray(block)
    for i in range(10):
        result[i] ^= key_bytes[(start_idx + i) % len(key_bytes)]
    return bytes(result)

def enclave_phase(block, key_bytes, round_num):
    result = bytearray(block)
    for i in range(10):
        idx = (round_num * 10 + i) % len(key_bytes)
        result[i] = ((result[i] + key_bytes[idx]) & 0xFF) ^ key_bytes[(idx + 5) % len(key_bytes)]
    return bytes(result)

def inv_enclave_phase(block, key_bytes, round_num):
    result = bytearray(block)
    for i in range(10):
        idx = (round_num * 10 + i) % len(key_bytes)
        original = (result[i] ^ key_bytes[(idx + 5) % len(key_bytes)]) - key_bytes[idx]
        result[i] = original & 0xFF
    return bytes(result)

def substitute_block(block, sbox):
    result = bytearray()
    for byte in block:
        high = (byte >> 4) & 0x0F
        low = byte & 0x0F
        result.append((sbox[high] << 4) | sbox[low])
    return bytes(result)

def expand_key(key_128):
    expanded = bytearray(key_128)
    for i in range(10):
        for j in range(16):
            expanded.append((expanded[-16] ^ expanded[-8] ^ (j & 0xFF)) & 0xFF)
    return bytes(expanded)

class REDOCII:
    def __init__(self, key):
        if len(key) == 16:
            self.key = key
        else:
            self.key = key.ljust(16, b'\x00')[:16]
        self.expanded_key = expand_key(self.key)
    
    def encrypt_block(self, plaintext):
        if len(plaintext) != 10:
            raise ValueError("Block must be 10 bytes")
        
        block = plaintext
        
        for round_num in range(10):
            block = permute_block(block)
            
            key_start = round_num * 16
            block = xor_with_key(block, self.expanded_key, key_start)
            
            key_start = round_num * 16 + 5
            block = xor_with_key(block, self.expanded_key, key_start)
            
            block = enclave_phase(block, self.expanded_key, round_num)
            
            block = substitute_block(block, S_BOX)
            
            block = substitute_block(block, S_BOX)
        
        return block
    
    def decrypt_block(self, ciphertext):
        if len(ciphertext) != 10:
            raise ValueError("Block must be 10 bytes")
        
        block = ciphertext
        
        for round_num in range(9, -1, -1):
            block = substitute_block(block, INV_S_BOX)
            
            block = substitute_block(block, INV_S_BOX)
            
            block = inv_enclave_phase(block, self.expanded_key, round_num)
            
            key_start = round_num * 16 + 5
            block = xor_with_key(block, self.expanded_key, key_start)
            
            key_start = round_num * 16
            block = xor_with_key(block, self.expanded_key, key_start)
            
            block = inv_permute_block(block)
        
        return block
    
    def pad_data(self, data):
        pad_len = 10 - (len(data) % 10)
        if pad_len == 10:
            pad_len = 10
        return data + bytes([pad_len] * pad_len)
    
    def unpad_data(self, data):
        pad_len = data[-1]
        if pad_len < 1 or pad_len > 10:
            return data
        return data[:-pad_len]
    
    def encrypt(self, plaintext):
        if isinstance(plaintext, str):
            plaintext = plaintext.encode('utf-8')
        
        padded = self.pad_data(plaintext)
        ciphertext = bytearray()
        
        for i in range(0, len(padded), 10):
            block = padded[i:i+10]
            encrypted_block = self.encrypt_block(block)
            ciphertext.extend(encrypted_block)
        
        return bytes(ciphertext)
    
    def decrypt(self, ciphertext):
        if isinstance(ciphertext, str):
            ciphertext = bytes.fromhex(ciphertext)
        
        plaintext = bytearray()
        
        for i in range(0, len(ciphertext), 10):
            block = ciphertext[i:i+10]
            if len(block) == 10:
                decrypted_block = self.decrypt_block(block)
                plaintext.extend(decrypted_block)
        
        return self.unpad_data(bytes(plaintext))

class CryptoApp:
    def __init__(self, root):
        self.root = root
        self.root.title("REDOC-II Encryption Tool")
        self.root.geometry("800x650")
        
        self.cipher = None
        self.init_key()
        
        tk.Label(root, text="REDOC-II Cipher (10 rounds)", font=("Arial", 16, "bold")).pack(pady=10)
        
        key_frame = tk.Frame(root)
        key_frame.pack(pady=5)
        tk.Label(key_frame, text="Key (16 bytes / 32 hex chars):").pack(side=tk.LEFT)
        self.key_entry = tk.Entry(key_frame, width=50)
        self.key_entry.pack(side=tk.LEFT, padx=5)
        self.key_entry.insert(0, "0123456789ABCDEF0123456789ABCDEF")
        tk.Button(key_frame, text="Set Key", command=self.set_key).pack(side=tk.LEFT)
        
        input_frame = tk.Frame(root)
        input_frame.pack(pady=5, fill=tk.X, padx=10)
        tk.Label(input_frame, text="Input Text:", font=("Arial", 10, "bold")).pack(side=tk.LEFT)
        tk.Button(input_frame, text="📋 Paste", command=self.paste_input, bg="#e0e0e0", width=8).pack(side=tk.RIGHT, padx=2)
        tk.Button(input_frame, text="📋 Copy", command=self.copy_input, bg="#e0e0e0", width=8).pack(side=tk.RIGHT, padx=2)
        
        self.input_text = scrolledtext.ScrolledText(root, height=8, width=90)
        self.input_text.pack(pady=5)
        
        btn_frame = tk.Frame(root)
        btn_frame.pack(pady=10)
        tk.Button(btn_frame, text="Encrypt", command=self.do_encrypt, bg="lightblue", width=12).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="Decrypt", command=self.do_decrypt, bg="lightgreen", width=12).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="Clear", command=self.clear_all, bg="lightgray", width=12).pack(side=tk.LEFT, padx=5)
        tk.Button(btn_frame, text="Swap ↑↓", command=self.swap_texts, bg="#ffcc99", width=12).pack(side=tk.LEFT, padx=5)
        
        output_frame = tk.Frame(root)
        output_frame.pack(pady=5, fill=tk.X, padx=10)
        tk.Label(output_frame, text="Output Text:", font=("Arial", 10, "bold")).pack(side=tk.LEFT)
        tk.Button(output_frame, text="📋 Paste", command=self.paste_output, bg="#e0e0e0", width=8).pack(side=tk.RIGHT, padx=2)
        tk.Button(output_frame, text="📋 Copy", command=self.copy_output, bg="#e0e0e0", width=8).pack(side=tk.RIGHT, padx=2)
        
        self.output_text = scrolledtext.ScrolledText(root, height=8, width=90)
        self.output_text.pack(pady=5)
        
        self.input_text.insert("1.0", "REDOC-II шифрование: Конфиденциальные данные сотрудника Иванова А.А. - зарплата 75000 рублей, паспорт 4512 345678, дата рождения 15.03.1985")
        
        self.status_label = tk.Label(root, text="Ready. Use 📋 buttons to paste/copy from clipboard", fg="green")
        self.status_label.pack(pady=5)
    
    def init_key(self):
        default_key = b"0123456789ABCDEF"
        self.cipher = REDOCII(default_key)
    
    def set_key(self):
        try:
            key_hex = self.key_entry.get().strip().replace(" ", "")
            if len(key_hex) == 32:
                key_bytes = bytes.fromhex(key_hex)
                self.cipher = REDOCII(key_bytes)
                self.status_label.config(text=f"Key set successfully", fg="green")
            elif len(key_hex) == 16:
                key_bytes = key_hex.encode('utf-8')
                self.cipher = REDOCII(key_bytes)
                self.status_label.config(text=f"Key set successfully (ASCII)", fg="green")
            else:
                self.status_label.config(text=f"Key must be 32 hex characters or 16 ASCII chars", fg="red")
        except Exception as e:
            self.status_label.config(text=f"Invalid key: {str(e)}", fg="red")
    
    def paste_input(self):
        try:
            text = self.root.clipboard_get()
            self.input_text.delete("1.0", tk.END)
            self.input_text.insert("1.0", text)
            self.status_label.config(text="Pasted to Input", fg="green")
        except:
            self.status_label.config(text="Clipboard is empty or inaccessible", fg="red")
    
    def copy_input(self):
        try:
            text = self.input_text.get("1.0", tk.END).strip()
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.status_label.config(text="Copied from Input", fg="green")
        except:
            self.status_label.config(text="Failed to copy", fg="red")
    
    def paste_output(self):
        try:
            text = self.root.clipboard_get()
            self.output_text.delete("1.0", tk.END)
            self.output_text.insert("1.0", text)
            self.status_label.config(text="Pasted to Output", fg="green")
        except:
            self.status_label.config(text="Clipboard is empty or inaccessible", fg="red")
    
    def copy_output(self):
        try:
            text = self.output_text.get("1.0", tk.END).strip()
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            self.status_label.config(text="Copied from Output", fg="green")
        except:
            self.status_label.config(text="Failed to copy", fg="red")
    
    def swap_texts(self):
        input_data = self.input_text.get("1.0", tk.END).strip()
        output_data = self.output_text.get("1.0", tk.END).strip()
        
        self.input_text.delete("1.0", tk.END)
        self.output_text.delete("1.0", tk.END)
        
        if output_data:
            self.input_text.insert("1.0", output_data)
        if input_data:
            self.output_text.insert("1.0", input_data)
        
        self.status_label.config(text="Swapped Input ↔ Output", fg="green")
    
    def do_encrypt(self):
        try:
            plaintext = self.input_text.get("1.0", tk.END).strip()
            if not plaintext:
                self.status_label.config(text="Please enter text to encrypt", fg="red")
                return
            
            ciphertext = self.cipher.encrypt(plaintext)
            hex_output = ciphertext.hex()
            
            self.output_text.delete("1.0", tk.END)
            self.output_text.insert("1.0", hex_output)
            self.status_label.config(text=f"Encrypted successfully. Length: {len(ciphertext)} bytes", fg="green")
        except Exception as e:
            self.status_label.config(text=f"Encryption error: {str(e)}", fg="red")
    
    def do_decrypt(self):
        try:
            input_data = self.input_text.get("1.0", tk.END).strip()
            if not input_data:
                self.status_label.config(text="Please enter hex or text to decrypt", fg="red")
                return
            
            try:
                ciphertext = bytes.fromhex(input_data)
            except ValueError:
                ciphertext = input_data.encode('utf-8')
            
            plaintext = self.cipher.decrypt(ciphertext)
            
            try:
                output_str = plaintext.decode('utf-8')
            except:
                output_str = plaintext.hex()
            
            self.output_text.delete("1.0", tk.END)
            self.output_text.insert("1.0", output_str)
            self.status_label.config(text=f"Decrypted successfully", fg="green")
        except Exception as e:
            self.status_label.config(text=f"Decryption error: {str(e)}", fg="red")
    
    def clear_all(self):
        self.input_text.delete("1.0", tk.END)
        self.output_text.delete("1.0", tk.END)
        self.status_label.config(text="Cleared", fg="green")

if __name__ == "__main__":
    root = tk.Tk()
    app = CryptoApp(root)
    root.mainloop()