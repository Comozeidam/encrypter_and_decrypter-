import tkinter as tk
from tkinter import filedialog, messagebox
from pathlib import Path
import threading

# Import the encryption/decryption functions (paste them here or import from your module)
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend

MAGIC = b'ENCRGCM1'
SALT_SIZE = 16
IV_SIZE = 12
TAG_SIZE = 16
KDF_ITERS = 390_000
KEY_SIZE = 32
CHUNK = 64 * 1024

def derive_key(password: str, salt: bytes) -> bytes:
    password_bytes = password.encode('utf-8')
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=KDF_ITERS,
        backend=default_backend()
    )
    return kdf.derive(password_bytes)

def encrypt_file(password: str, in_path: Path, out_path: Path):
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
    iv = os.urandom(IV_SIZE)

    cipher = Cipher(algorithms.AES(key), modes.GCM(iv), backend=default_backend())
    encryptor = cipher.encryptor()

    with open(in_path, 'rb') as fin, open(out_path, 'wb') as fout:
        fout.write(MAGIC)
        fout.write(salt)
        fout.write(iv)

        while True:
            chunk = fin.read(CHUNK)
            if not chunk:
                break
            ct = encryptor.update(chunk)
            if ct:
                fout.write(ct)

        encryptor.finalize()
        tag = encryptor.tag
        fout.write(tag)

def decrypt_file(password: str, in_path: Path, out_path: Path):
    filesize = in_path.stat().st_size
    header_size = len(MAGIC) + SALT_SIZE + IV_SIZE

    if filesize < header_size + TAG_SIZE:
        raise ValueError("Input file too small to be valid.")

    with open(in_path, 'rb') as fin:
        magic = fin.read(len(MAGIC))
        if magic != MAGIC:
            raise ValueError("File format not recognized.")

        salt = fin.read(SALT_SIZE)
        iv = fin.read(IV_SIZE)

        fin.seek(filesize - TAG_SIZE)
        tag = fin.read(TAG_SIZE)

        key = derive_key(password, salt)
        cipher = Cipher(algorithms.AES(key), modes.GCM(iv, tag), backend=default_backend())
        decryptor = cipher.decryptor()

        fin.seek(header_size)
        bytes_left = filesize - header_size - TAG_SIZE

        with open(out_path, 'wb') as fout:
            while bytes_left > 0:
                read_len = CHUNK if bytes_left >= CHUNK else bytes_left
                chunk = fin.read(read_len)
                if not chunk:
                    break
                pt = decryptor.update(chunk)
                if pt:
                    fout.write(pt)
                bytes_left -= len(chunk)

            decryptor.finalize()

# Now the GUI part

class AESGuiApp:
    def __init__(self, root):
        self.root = root
        root.title("AES-256-GCM File Encryptor/Decryptor")

        # Input file selector
        self.in_label = tk.Label(root, text="Input File:")
        self.in_label.grid(row=0, column=0, sticky="e", padx=5, pady=5)
        self.in_entry = tk.Entry(root, width=50)
        self.in_entry.grid(row=0, column=1, padx=5, pady=5)
        self.in_button = tk.Button(root, text="Browse...", command=self.browse_in)
        self.in_button.grid(row=0, column=2, padx=5, pady=5)

        # Output file selector
        self.out_label = tk.Label(root, text="Output File:")
        self.out_label.grid(row=1, column=0, sticky="e", padx=5, pady=5)
        self.out_entry = tk.Entry(root, width=50)
        self.out_entry.grid(row=1, column=1, padx=5, pady=5)
        self.out_button = tk.Button(root, text="Browse...", command=self.browse_out)
        self.out_button.grid(row=1, column=2, padx=5, pady=5)

        # Password entry
        self.pwd_label = tk.Label(root, text="Password:")
        self.pwd_label.grid(row=2, column=0, sticky="e", padx=5, pady=5)
        self.pwd_entry = tk.Entry(root, width=50, show="*")
        self.pwd_entry.grid(row=2, column=1, padx=5, pady=5)

        # Encrypt button
        self.encrypt_button = tk.Button(root, text="Encrypt", command=self.encrypt)
        self.encrypt_button.grid(row=3, column=1, sticky="w", padx=5, pady=10)

        # Decrypt button
        self.decrypt_button = tk.Button(root, text="Decrypt", command=self.decrypt)
        self.decrypt_button.grid(row=3, column=1, sticky="e", padx=5, pady=10)

        # Status box
        self.status_text = tk.Text(root, height=6, width=70, state="disabled", wrap="word")
        self.status_text.grid(row=4, column=0, columnspan=3, padx=5, pady=5)

    def browse_in(self):
        filename = filedialog.askopenfilename()
        if filename:
            self.in_entry.delete(0, tk.END)
            self.in_entry.insert(0, filename)

    def browse_out(self):
        filename = filedialog.asksaveasfilename(defaultextension=".bin")
        if filename:
            self.out_entry.delete(0, tk.END)
            self.out_entry.insert(0, filename)

    def log(self, message):
        self.status_text.config(state="normal")
        self.status_text.insert(tk.END, message + "\n")
        self.status_text.see(tk.END)
        self.status_text.config(state="disabled")

    def encrypt(self):
        threading.Thread(target=self._encrypt).start()

    def _encrypt(self):
        in_file = self.in_entry.get()
        out_file = self.out_entry.get()
        pwd = self.pwd_entry.get()

        if not in_file or not out_file or not pwd:
            self.log("Please provide input file, output file, and password.")
            return

        in_path = Path(in_file)
        out_path = Path(out_file)

        if not in_path.exists():
            self.log(f"Input file '{in_path}' not found.")
            return

        try:
            encrypt_file(pwd, in_path, out_path)
            self.log(f"Encrypted '{in_path}' -> '{out_path}'.")
        except Exception as e:
            self.log(f"Encryption failed: {e}")

    def decrypt(self):
        threading.Thread(target=self._decrypt).start()

    def _decrypt(self):
        in_file = self.in_entry.get()
        out_file = self.out_entry.get()
        pwd = self.pwd_entry.get()

        if not in_file or not out_file or not pwd:
            self.log("Please provide input file, output file, and password.")
            return

        in_path = Path(in_file)
        out_path = Path(out_file)

        if not in_path.exists():
            self.log(f"Input file '{in_path}' not found.")
            return

        try:
            decrypt_file(pwd, in_path, out_path)
            self.log(f"Decrypted '{in_path}' -> '{out_path}'.")
        except Exception as e:
            self.log(f"Decryption failed: {e}")

if __name__ == '__main__':
    root = tk.Tk()
    app = AESGuiApp(root)
    root.mainloop()
