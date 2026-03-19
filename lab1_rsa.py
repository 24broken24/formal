import random
import tkinter as tk
from tkinter import ttk, messagebox


def egcd(a: int, b: int):
    if b == 0:
        return a, 1, 0
    g, x1, y1 = egcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def modinv(a: int, mod: int) -> int:
    a %= mod
    g, x, _ = egcd(a, mod)
    if g != 1:
        raise ValueError("Обратный элемент не существует")
    return x % mod


def gcd(a: int, b: int) -> int:
    while b:
        a, b = b, a % b
    return abs(a)


def is_probable_prime(n: int, rounds: int = 8) -> bool:
    """Miller-Rabin primality test (достаточно для учебной работы)."""
    if n < 2:
        return False
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29]
    for p in small:
        if n == p:
            return True
        if n % p == 0:
            return False

    d = n - 1
    s = 0
    while d % 2 == 0:
        s += 1
        d //= 2

    for _ in range(rounds):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        witness = True
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                witness = False
                break
        if witness:
            return False
    return True


def random_odd_bits(bits: int) -> int:
    x = random.getrandbits(bits)
    x |= (1 << (bits - 1))
    x |= 1
    return x


def generate_prime(bits: int) -> int:
    while True:
        cand = random_odd_bits(bits)
        if is_probable_prime(cand):
            return cand


def generate_rsa_keys(bits: int = 32):
    if bits < 16:
        raise ValueError("Слишком маленький размер ключа")
    half = bits // 2
    p = generate_prime(half)
    q = generate_prime(half)
    while q == p:
        q = generate_prime(half)

    n = p * q
    phi = (p - 1) * (q - 1)

    e = 65537
    if gcd(e, phi) != 1:
        e = 3
        while gcd(e, phi) != 1:
            e += 2

    d = modinv(e, phi)
    public_key = {"e": e, "n": n}
    private_key = {"d": d, "n": n, "p": p, "q": q, "phi": phi}
    return public_key, private_key


def encrypt_int(m: int, pub: dict) -> int:
    n, e = pub["n"], pub["e"]
    if m < 0 or m >= n:
        raise ValueError(f"Число должно быть в диапазоне [0, {n - 1}]")
    return pow(m, e, n)


def decrypt_int(c: int, prv: dict) -> int:
    n, d = prv["n"], prv["d"]
    if c < 0 or c >= n:
        raise ValueError(f"Шифртекст должен быть в диапазоне [0, {n - 1}]")
    return pow(c, d, n)


class RSAApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ЛР1 RSA")
        self.geometry("920x620")
        self.public_key = None
        self.private_key = None
        self._build_ui()

    def _build_ui(self):
        frm = ttk.Frame(self, padding=10)
        frm.pack(fill="both", expand=True)

        ttk.Label(frm, text="Ключи и операции шифрования (RSA)", font=("Arial", 13, "bold")).pack(anchor="w", pady=(0, 10))

        keys_box = ttk.LabelFrame(frm, text="1) Генерация ключей")
        keys_box.pack(fill="x", pady=5)
        row = ttk.Frame(keys_box)
        row.pack(fill="x", padx=10, pady=10)

        ttk.Label(row, text="Размер ключа (бит):").grid(row=0, column=0, sticky="w")
        self.bits_var = tk.StringVar(value="32")
        ttk.Combobox(row, textvariable=self.bits_var, values=["32", "48", "64"], width=8, state="readonly").grid(row=0, column=1, padx=10)
        ttk.Button(row, text="Сгенерировать ключи", command=self.on_generate).grid(row=0, column=2, padx=10)

        self.public_text = tk.Text(frm, height=5)
        self.public_text.pack(fill="x", pady=(5, 0))
        self.public_text.insert("1.0", "Публичный ключ будет здесь...\n")

        self.private_text = tk.Text(frm, height=6)
        self.private_text.pack(fill="x", pady=(5, 0))
        self.private_text.insert("1.0", "Секретный ключ будет здесь...\n")

        ops_box = ttk.LabelFrame(frm, text="2) Шифрование/дешифрование")
        ops_box.pack(fill="both", expand=True, pady=8)
        ops_box.columnconfigure(2, weight=1)

        self.mode_var = tk.StringVar(value="int")
        ttk.Label(ops_box, text="Режим сообщения:").grid(row=0, column=0, sticky="w", padx=10, pady=8)
        ttk.Radiobutton(ops_box, text="Целое число", value="int", variable=self.mode_var, command=self._toggle_mode).grid(row=1, column=0, sticky="w", padx=10)
        ttk.Radiobutton(ops_box, text="Текст", value="text", variable=self.mode_var, command=self._toggle_mode).grid(row=2, column=0, sticky="w", padx=10)

        ttk.Label(ops_box, text="Целое число m:").grid(row=1, column=1, sticky="w", padx=10)
        self.int_var = tk.StringVar(value="123")
        self.int_entry = ttk.Entry(ops_box, textvariable=self.int_var)
        self.int_entry.grid(row=1, column=2, sticky="ew", padx=10)

        ttk.Label(ops_box, text="Текстовая строка (UTF-8):").grid(row=2, column=1, sticky="w", padx=10)
        self.text_var = tk.StringVar(value="Hello RSA")
        self.text_entry = ttk.Entry(ops_box, textvariable=self.text_var)
        self.text_entry.grid(row=2, column=2, sticky="ew", padx=10)

        self._toggle_mode()

        ttk.Label(ops_box, text="Шифртекст c:").grid(row=3, column=0, sticky="w", padx=10, pady=8)
        self.c_var = tk.StringVar(value="")
        ttk.Entry(ops_box, textvariable=self.c_var).grid(row=3, column=1, columnspan=2, sticky="ew", padx=10)

        ttk.Button(ops_box, text="Зашифровать", command=self.on_encrypt).grid(row=4, column=2, sticky="w", padx=10)
        ttk.Button(ops_box, text="Расшифровать", command=self.on_decrypt).grid(row=5, column=2, sticky="w", padx=10, pady=(0, 8))

        ttk.Label(ops_box, text="Зашифрованное сообщение:").grid(row=5, column=0, sticky="w", padx=10)
        self.enc_text = tk.Text(ops_box, height=4)
        self.enc_text.grid(row=5, column=1, sticky="ew", padx=10, pady=(0, 6))

        ttk.Label(ops_box, text="Расшифрованное сообщение:").grid(row=6, column=0, sticky="w", padx=10)
        self.dec_text = tk.Text(ops_box, height=4)
        self.dec_text.grid(row=6, column=1, columnspan=2, sticky="ew", padx=10, pady=(0, 10))

    def _toggle_mode(self):
        mode = self.mode_var.get()
        if mode == "int":
            self.int_entry.configure(state="normal")
            self.text_entry.configure(state="disabled")
        else:
            self.int_entry.configure(state="disabled")
            self.text_entry.configure(state="normal")

    def on_generate(self):
        try:
            bits = int(self.bits_var.get())
            pub, prv = generate_rsa_keys(bits)
            self.public_key, self.private_key = pub, prv
            self.public_text.delete("1.0", "end")
            self.public_text.insert("1.0", f"e={pub['e']}\nn={pub['n']}\n")

            self.private_text.delete("1.0", "end")
            self.private_text.insert(
                "1.0",
                f"d={prv['d']}\nn={prv['n']}\np={prv['p']}\nq={prv['q']}\nphi={prv['phi']}\n"
            )
            self.c_var.set("")
            self.enc_text.delete("1.0", "end")
            self.enc_text.insert("1.0", "Ключи сгенерированы.\n")
            self.dec_text.delete("1.0", "end")
        except Exception as e:
            messagebox.showerror("Ошибка", f"Не удалось сгенерировать ключи: {e}")

    def on_encrypt(self):
        try:
            if self.public_key is None:
                raise ValueError("Сначала сгенерируйте ключи")
            mode = self.mode_var.get()
            if mode == "int":
                m = int(self.int_var.get())
                c = encrypt_int(m, self.public_key)
                self.c_var.set(str(c))
                self.enc_text.delete("1.0", "end")
                self.enc_text.insert("1.0", f"Зашифровано.\nm={m}\nШифртекст c={c}\n")
            else:
                text = self.text_var.get()
                data = text.encode("utf-8")
                if not data:
                    raise ValueError("Текстовая строка пуста")
                n = self.public_key["n"]
                if n <= 255:
                    raise ValueError("Слишком маленький модуль n для текстового режима")

                c_list = [encrypt_int(b, self.public_key) for b in data]
                packed = f"txt:{len(data)}:{','.join(map(str, c_list))}"
                human = " ".join(map(str, c_list))
                self.c_var.set(packed)
                self.enc_text.delete("1.0", "end")
                self.enc_text.insert(
                    "1.0",
                    f"Зашифровано как текст.\nЗашифрованная строка: {human}\n"
                    f"Символов: {len(text)}\nБайт: {len(data)}\n"
                )
        except Exception as e:
            messagebox.showerror("Ошибка", f"Шифрование не удалось: {e}")

    def on_decrypt(self):
        try:
            if self.private_key is None:
                raise ValueError("Сначала сгенерируйте ключи")
            c_raw = self.c_var.get().strip()
            if not c_raw:
                raise ValueError("Введите шифртекст c")

            if c_raw.startswith("txt:"):
                parts = c_raw.split(":", 2)
                if len(parts) != 3:
                    raise ValueError("Неверный формат текстового шифртекста")
                byte_len = int(parts[1])
                items = [x for x in parts[2].split(",") if x.strip()]
                if not items:
                    raise ValueError("Не найден список блоков шифртекста")

                data = bytearray()
                for item in items:
                    b = decrypt_int(int(item), self.private_key)
                    if b < 0 or b > 255:
                        raise ValueError("Некорректный байт после дешифрования")
                    data.append(b)
                data = data[:byte_len]
                text = bytes(data).decode("utf-8", errors="replace")
                self.dec_text.delete("1.0", "end")
                self.dec_text.insert("1.0", f"Расшифровано как текст.\nТекст: {text}\n")
            else:
                c = int(c_raw)
                m = decrypt_int(c, self.private_key)
                self.dec_text.delete("1.0", "end")
                self.dec_text.insert("1.0", f"Расшифровано.\nm={m}\n")
        except Exception as e:
            messagebox.showerror("Ошибка", f"Дешифрование не удалось: {e}")


def demo():
    pub, prv = generate_rsa_keys(32)
    m = 123
    c = encrypt_int(m, pub)
    m2 = decrypt_int(c, prv)
    print("RSA demo")
    print("n =", pub["n"])
    print("m =", m)
    print("c =", c)
    print("m' =", m2)


if __name__ == "__main__":
    import sys

    if "--demo" in sys.argv:
        demo()
    else:
        app = RSAApp()
        app.mainloop()

