import os
import json
import hashlib
import base64
import secrets
import tkinter as tk
from tkinter import messagebox, simpledialog, ttk
import time
import math

DATA_FILE = 'passwords.json'
MASTER_FILE = 'master.hash'


# -------------------------------
# FUNCIONES DE SEGURIDAD BÁSICA
# -------------------------------

def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_bytes(16)
    pwd_hash = hashlib.pbkdf2_hmac('sha256', password.encode(), salt, 100_000)
    return base64.b64encode(salt + pwd_hash).decode()

def verify_password(stored_hash, input_password):
    decoded = base64.b64decode(stored_hash.encode())
    salt = decoded[:16]
    stored_hash_bytes = decoded[16:]
    new_hash = hashlib.pbkdf2_hmac('sha256', input_password.encode(), salt, 100_000)
    return stored_hash_bytes == new_hash

def derive_key(master_password):
    return hashlib.sha256(master_password.encode()).digest()

def xor_encrypt_decrypt(data_bytes, key):
    key_repeated = (key * (len(data_bytes) // len(key) + 1))[:len(data_bytes)]
    return bytes(a ^ b for a, b in zip(data_bytes, key_repeated))

def encrypt_text(plain_text, key):
    data = plain_text.encode()
    encrypted = xor_encrypt_decrypt(data, key)
    return base64.b64encode(encrypted).decode()

def decrypt_text(cipher_text, key):
    data = base64.b64decode(cipher_text.encode())
    decrypted = xor_encrypt_decrypt(data, key)
    return decrypted.decode()


# -------------------------------
# GESTOR DE CONTRASEÑAS
# -------------------------------

class PasswordManager:
    def __init__(self, key):
        self.key = key
        self.data = self.load_data()

    def load_data(self):
        if not os.path.exists(DATA_FILE):
            return {}
        try:
            with open(DATA_FILE, 'r') as f:
                return json.load(f)
        except (json.JSONDecodeError, ValueError):
            messagebox.showwarning("Advertencia", "Archivo de datos corrupto, se creará uno nuevo.")
            return {}

    def save_data(self):
        with open(DATA_FILE, 'w') as f:
            json.dump(self.data, f, indent=4)

    def add_password(self, service, username, password):
        encrypted_password = encrypt_text(password, self.key)
        self.data[service] = {"username": username, "password": encrypted_password}
        self.save_data()
        messagebox.showinfo("Éxito", f"Contraseña guardada para {service}.")

    def get_password(self, service):
        if service not in self.data:
            messagebox.showerror("Error", "Servicio no encontrado.")
            return
        record = self.data[service]
        decrypted = decrypt_text(record["password"], self.key)
        messagebox.showinfo("Contraseña encontrada",
                            f"Servicio: {service}\nUsuario: {record['username']}\nContraseña: {decrypted}")

    def delete_password(self, service):
        if service in self.data:
            if messagebox.askyesno("Confirmar", f"¿Seguro que quieres eliminar la contraseña de {service}?"):
                del self.data[service]
                self.save_data()
                messagebox.showinfo("Eliminado", f"Contraseña de {service} eliminada correctamente.")
        else:
            messagebox.showerror("Error", "Servicio no encontrado.")

    def edit_password(self, service, new_username, new_password):
        if service not in self.data:
            messagebox.showerror("Error", "Servicio no encontrado.")
            return
        encrypted_password = encrypt_text(new_password, self.key)
        self.data[service] = {"username": new_username, "password": encrypted_password}
        self.save_data()
        messagebox.showinfo("Actualizado", f"Contraseña actualizada para {service}.")


# -------------------------------
# FUNCIONES EXTRA
# -------------------------------

def generate_secure_password(length=16, use_upper=True, use_numbers=True, use_symbols=True):
    chars = "abcdefghijklmnopqrstuvwxyz"
    if use_upper:
        chars += "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if use_numbers:
        chars += "0123456789"
    if use_symbols:
        chars += "!@#$%^&*()-_=+"
    return ''.join(secrets.choice(chars) for _ in range(length))

def evaluate_strength(password):
    score = 0
    if any(c.islower() for c in password): score += 1
    if any(c.isupper() for c in password): score += 1
    if any(c.isdigit() for c in password): score += 1
    if any(c in "!@#$%^&*()-_=+" for c in password): score += 1
    if len(password) >= 12: score += 1

    if score <= 2:
        return "Débil", "red"
    elif score == 3:
        return "Media", "orange"
    else:
        return "Fuerte", "green"

def human_readable_seconds(seconds):
    """Devuelve una representación humana: horas, minutos, segundos, o años/días si es grande."""
    seconds = float(seconds)
    if seconds < 1:
        return f"{seconds:.3f} s"
    # límites
    minute = 60
    hour = 3600
    day = 86400
    year = 365 * day

    if seconds < minute:
        return f"{int(seconds)} segundos"
    if seconds < hour:
        m, s = divmod(int(seconds), 60)
        return f"{m} minutos, {s} segundos"
    if seconds < day:
        h, rem = divmod(int(seconds), 3600)
        m, s = divmod(rem, 60)
        return f"{h} horas, {m} minutos, {s} segundos"
    if seconds < year:
        d, rem = divmod(int(seconds), day)
        h, rem2 = divmod(rem, 3600)
        m, s = divmod(rem2, 60)
        return f"{d} días, {h} horas"
    years = seconds / year
    if years < 100:
        return f"{int(years)} años"
    return "≈ más de 100 años"

def estimate_crack_time(password):
    """
    Estima el tiempo (en segundos) y devuelve una cadena humanizada.
    Usa una suposición de 1e9 intentos/seg como referencia (GPU potente).
    Se protege contra overflow usando log10.
    """
    # calcular tamaño del conjunto de caracteres
    char_space = 0
    if any(c.islower() for c in password): char_space += 26
    if any(c.isupper() for c in password): char_space += 26
    if any(c.isdigit() for c in password): char_space += 10
    if any(c in "!@#$%^&*()-_=+" for c in password): char_space += 15
    if char_space == 0:
        char_space = len(set(password)) or 1

    length = len(password)
    # usar logs para evitar overflow: log10(total_combinations) = length * log10(char_space)
    try:
        log10_combinations = length * math.log10(char_space)
    except ValueError:
        # en caso absurdo
        return "Cálculo no disponible"

    # si el número de combinaciones es gigantesco, devolver mensaje abreviado
    # compararemos con el umbral de 100 años en segundos:
    guesses_per_second = 1e9  # referencia
    log10_guesses_per_second = math.log10(guesses_per_second)
    # log10(seconds) = log10(combinations/2) - log10(guesses_per_second)
    log10_avg_guesses = log10_combinations - math.log10(2)
    log10_seconds = log10_avg_guesses - log10_guesses_per_second

    # si log10_seconds mayor que log10(100 años en segundos) -> "≈ más de 100 años"
    seconds_100_years = 100 * 365 * 24 * 3600
    if log10_seconds > math.log10(seconds_100_years):
        return "≈ más de 100 años"

    # si no, calculamos segundos de manera segura
    # si log10_combinations es razonable, podemos calcular combinaciones
    try:
        combinations = char_space ** length
        avg_guesses = combinations / 2.0
        seconds = avg_guesses / guesses_per_second
    except OverflowError:
        # fallback usando potencias de 2 con logs ( menos probable aquí ya cubierto )
        seconds = 10 ** log10_seconds

    return human_readable_seconds(seconds)


# -------------------------------
# INTERFAZ CON TKINTER
# -------------------------------

class PasswordManagerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("🔐 Tu Bóveda Segura de Contraseñas")
        self.root.geometry("480x530")
        self.root.resizable(False, False)
        self.manager = None
        self.key = None
        self.idle_time = 180  # segundos (3 minutos)
        self.remaining_time = self.idle_time
        self.timer_label = None
        self.last_activity_time = time.time()

        style = ttk.Style()
        style.configure("TButton", font=("Arial", 10), padding=6)
        style.configure("TLabel", font=("Arial", 11))
        style.configure("Title.TLabel", font=("Arial", 16, "bold"))
        style.configure("Timer.TLabel", font=("Courier", 10, "bold"), foreground="gray")

        self.login_frame()

    def reset_idle_timer(self):
        self.remaining_time = self.idle_time
        self.last_activity_time = time.time()

    def update_timer(self):
        self.remaining_time -= 1
        if self.remaining_time <= 0:
            self.lock_app()
            return
        if self.timer_label:
            mins, secs = divmod(self.remaining_time, 60)
            self.timer_label.config(text=f"Bloqueo en: {mins:02d}:{secs:02d}")
        self.root.after(1000, self.update_timer)

    def lock_app(self):
        messagebox.showinfo("Bloqueo", "Tiempo agotado. La aplicación se ha bloqueado por seguridad.")
        self.login_frame()

    def clear_window(self):
        for widget in self.root.winfo_children():
            widget.destroy()

    def login_frame(self):
        self.clear_window()
        tk.Label(self.root, text="🔒 Tu Bóveda Segura de Contraseñas", font=("Arial", 16, "bold")).pack(pady=20)

        tk.Label(self.root, text="Introduce la contraseña maestra:" if os.path.exists(MASTER_FILE)
                 else "Crea una nueva contraseña maestra:").pack(pady=5)

        self.master_entry = tk.Entry(self.root, show="*", width=30)
        self.master_entry.pack(pady=5)

        show_var = tk.BooleanVar(value=False)
        tk.Checkbutton(self.root, text="Mostrar contraseña", variable=show_var,
                       command=lambda: self.master_entry.config(show="" if show_var.get() else "*")).pack()

        ttk.Button(self.root, text="Entrar" if os.path.exists(MASTER_FILE) else "Crear",
                   command=self.verify_master_password if os.path.exists(MASTER_FILE)
                   else self.create_master_password).pack(pady=10)

    def create_master_password(self):
        master_pwd = self.master_entry.get()
        if not master_pwd:
            messagebox.showwarning("Advertencia", "Debe ingresar una contraseña.")
            return
        master_hash = hash_password(master_pwd)
        with open(MASTER_FILE, 'w') as f:
            f.write(master_hash)
        messagebox.showinfo("Listo", "Contraseña maestra creada exitosamente.")
        self.key = derive_key(master_pwd)
        self.manager = PasswordManager(self.key)
        self.main_menu()

    def verify_master_password(self):
        master_pwd = self.master_entry.get()
        with open(MASTER_FILE, 'r') as f:
            stored_hash = f.read()
        if not verify_password(stored_hash, master_pwd):
            messagebox.showerror("Error", "Contraseña incorrecta.")
            return
        self.key = derive_key(master_pwd)
        self.manager = PasswordManager(self.key)
        self.main_menu()

    def main_menu(self):
        self.clear_window()
        ttk.Label(self.root, text="🔐 Tu Bóveda Segura de Contraseñas", style="Title.TLabel").pack(pady=15)

        ttk.Button(self.root, text="Añadir contraseña", width=30, command=self.add_password_window).pack(pady=4)
        ttk.Button(self.root, text="Mostrar contraseña", width=30, command=self.show_password_window).pack(pady=4)
        ttk.Button(self.root, text="Editar contraseña", width=30, command=self.edit_password_window).pack(pady=4)
        ttk.Button(self.root, text="Eliminar contraseña", width=30, command=self.delete_password_window).pack(pady=4)
        ttk.Button(self.root, text="Generar contraseña segura", width=30, command=self.generate_password_window).pack(pady=4)
        ttk.Button(self.root, text="Verificar seguridad de contraseña", width=30, command=self.check_strength_window).pack(pady=4)
        ttk.Button(self.root, text="Cambiar contraseña maestra", width=30, command=self.change_master_password).pack(pady=4)
        ttk.Button(self.root, text="⏱️ Configurar tiempo de bloqueo", width=30, command=self.set_timer_window).pack(pady=4)
        ttk.Button(self.root, text="Salir", width=30, command=self.root.destroy).pack(pady=8)

        self.timer_label = ttk.Label(self.root, text="", style="Timer.TLabel")
        self.timer_label.pack(pady=10)
        self.reset_idle_timer()
        self.update_timer()

    def add_password_window(self):
        self.reset_idle_timer()
        service = simpledialog.askstring("Nuevo servicio", "Nombre del servicio:")
        username = simpledialog.askstring("Usuario", "Nombre de usuario:")
        password = simpledialog.askstring("Contraseña", "Ingrese la contraseña:", show="*")
        if service and username and password:
            self.manager.add_password(service, username, password)

    def show_password_window(self):
        self.reset_idle_timer()
        service = simpledialog.askstring("Buscar servicio", "Ingrese el nombre del servicio:")
        if service:
            self.manager.get_password(service)

    def edit_password_window(self):
        self.reset_idle_timer()
        service = simpledialog.askstring("Editar servicio", "Ingrese el nombre del servicio:")
        if not service: return
        new_user = simpledialog.askstring("Nuevo usuario", "Ingrese el nuevo nombre de usuario:")
        new_pass = simpledialog.askstring("Nueva contraseña", "Ingrese la nueva contraseña:", show="*")
        if new_user and new_pass:
            self.manager.edit_password(service, new_user, new_pass)

    def delete_password_window(self):
        self.reset_idle_timer()
        service = simpledialog.askstring("Eliminar servicio", "Ingrese el nombre del servicio:")
        if service:
            self.manager.delete_password(service)

    def change_master_password(self):
        self.reset_idle_timer()
        old = simpledialog.askstring("Cambio de contraseña", "Contraseña actual:", show="*")
        with open(MASTER_FILE, 'r') as f:
            stored_hash = f.read()
        if not verify_password(stored_hash, old):
            messagebox.showerror("Error", "Contraseña actual incorrecta.")
            return
        new = simpledialog.askstring("Nueva contraseña", "Ingrese la nueva contraseña:", show="*")
        confirm = simpledialog.askstring("Confirmar", "Repita la nueva contraseña:", show="*")
        if new != confirm:
            messagebox.showerror("Error", "Las contraseñas no coinciden.")
            return
        new_key = derive_key(new)
        # Re-encriptar todos los datos
        new_data = {}
        for s, rec in self.manager.data.items():
            dec = decrypt_text(rec["password"], self.key)
            new_data[s] = {"username": rec["username"], "password": encrypt_text(dec, new_key)}
        self.manager.data = new_data
        self.manager.save_data()
        with open(MASTER_FILE, 'w') as f:
            f.write(hash_password(new))
        messagebox.showinfo("Éxito", "Contraseña maestra actualizada y datos re-encriptados.")
        self.key = new_key

    def set_timer_window(self):
        value = simpledialog.askinteger("Tiempo de bloqueo", "Ingrese tiempo en minutos:", minvalue=1, maxvalue=30)
        if value:
            self.idle_time = value * 60
            self.reset_idle_timer()
            messagebox.showinfo("Actualizado", f"El bloqueo automático se activará tras {value} minutos de inactividad.")

    def generate_password_window(self):
        self.reset_idle_timer()
        win = tk.Toplevel(self.root)
        win.title("Generador de Contraseñas Seguras")
        win.geometry("360x300")
        win.resizable(False, False)
        tk.Label(win, text="🔐 Generador de Contraseñas", font=("Arial", 14, "bold")).pack(pady=10)
        length_var = tk.IntVar(value=12)
        tk.Label(win, text="Longitud:").pack()
        tk.Spinbox(win, from_=6, to=64, textvariable=length_var, width=5).pack(pady=5)
        upper, nums, sym = tk.BooleanVar(value=True), tk.BooleanVar(value=True), tk.BooleanVar(value=True)
        tk.Checkbutton(win, text="Mayúsculas", variable=upper).pack()
        tk.Checkbutton(win, text="Números", variable=nums).pack()
        tk.Checkbutton(win, text="Símbolos", variable=sym).pack()
        res = tk.Label(win, text="", font=("Courier", 10)); res.pack(pady=8)
        ttk.Button(win, text="Generar", command=lambda: res.config(text=generate_secure_password(length_var.get(), upper.get(), nums.get(), sym.get()))).pack(pady=10)
        ttk.Button(win, text="Cerrar", command=win.destroy).pack(pady=5)

    def check_strength_window(self):
        self.reset_idle_timer()
        win = tk.Toplevel(self.root)
        win.title("Verificar seguridad de contraseña")
        win.geometry("420x260")
        win.resizable(False, False)
        tk.Label(win, text="🧠 Verificador de Seguridad", font=("Arial", 14, "bold")).pack(pady=10)
        tk.Label(win, text="Introduce una contraseña:").pack()
        pwd_entry = tk.Entry(win, show="*", width=40)
        pwd_entry.pack(pady=5)
        strength_lbl = tk.Label(win, text="", font=("Arial", 11, "bold"))
        strength_lbl.pack(pady=5)
        time_lbl = tk.Label(win, text="", font=("Arial", 10))
        time_lbl.pack(pady=5)

        def check_strength():
            pwd = pwd_entry.get()
            if not pwd:
                messagebox.showwarning("Advertencia", "Ingrese una contraseña.")
                return
            level, color = evaluate_strength(pwd)
            human_time = estimate_crack_time(pwd)
            strength_lbl.config(text=f"Nivel: {level}", fg=color)
            time_lbl.config(text=f"Tiempo estimado para descifrar: {human_time}")

        ttk.Button(win, text="Verificar", command=check_strength).pack(pady=10)
        ttk.Button(win, text="Cerrar", command=win.destroy).pack(pady=5)


# -------------------------------
# EJECUCIÓN
# -------------------------------

if __name__ == "__main__":
    root = tk.Tk()
    app = PasswordManagerApp(root)
    root.mainloop()
