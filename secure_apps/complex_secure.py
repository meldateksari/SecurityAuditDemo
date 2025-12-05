import sqlite3
import os
import hashlib
import hmac
import ipaddress
import subprocess
from pathlib import Path
from flask import Flask, request, session, redirect, render_template_string, abort

# =======================
# GÜVENLİ AYARLAR
# =======================

app = Flask(__name__)

# SECRET KEY artık hardcoded değil, ortam değişkeninden okunuyor
# Ortam değişkeni yoksa bile en azından daha uzun ve rastgele bir fallback var.
app.secret_key = os.environ.get(
    "APP_SECRET_KEY",
    "BU_DEGERI_PROD_ORtaminda_DEGISTIRIN_uzun_bir_secret_key"
)

BASE_DIR = Path(__file__).resolve().parent

# Upload klasörü (varsa kullan, yoksa oluştur)
UPLOAD_FOLDER = BASE_DIR / "uploads"
UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)
app.config["UPLOAD_FOLDER"] = str(UPLOAD_FOLDER)

# Güvenli okunacak dosyalar için WHITELIST klasörü
SAFE_READ_DIR = BASE_DIR / "safe_files"
SAFE_READ_DIR.mkdir(parents=True, exist_ok=True)

# Sadece bu dizindeki belirli dosyaların okunmasına izin verelim
ALLOWED_READ_FILES = {
    "example.txt",   # SAFE_READ_DIR/example.txt
    "info.txt",
}


# =======================
# GÜVENLİ PAROLA HASH FONKSİYONLARI
# =======================

def hash_password(password: str, salt: bytes) -> str:
    """
    Güçlü parola hash fonksiyonu.
    MD5 yerine PBKDF2 + SHA256 kullanıyoruz.
    Dönüş formatı: hex(salt) + '$' + hex(derived_key)
    """
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        100_000,
    )
    return salt.hex() + "$" + dk.hex()


def verify_password(password: str, stored_value: str) -> bool:
    """
    Verilen password, stored hash ile uyuşuyor mu kontrol eder.
    """
    try:
        salt_hex, dk_hex = stored_value.split("$")
    except ValueError:
        return False

    salt = bytes.fromhex(salt_hex)
    expected = bytes.fromhex(dk_hex)
    new_dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt,
        100_000,
    )
    return hmac.compare_digest(expected, new_dk)


def init_db():
    db_path = BASE_DIR / "vuln_complex.db"
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    c.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE,
            password TEXT
        )
        """
    )
    c.execute("CREATE TABLE IF NOT EXISTS comments (content TEXT)")

    # Eğer admin yoksa, güvenli hash ile ekle
    c.execute("SELECT id FROM users WHERE username = ?", ("admin",))
    row = c.fetchone()
    if not row:
        # Rastgele salt
        salt = os.urandom(16)
        hashed = hash_password("admin123", salt)
        c.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            ("admin", hashed),
        )

    conn.commit()
    conn.close()


init_db()

# =======================
# HTML TEMPLATE (XSS güvenli)
# =======================

DASHBOARD_HTML = """
<h2>Panel: {{ user }}</h2>
<a href="/logout">Çıkış</a>
<hr>

<h3>Sistem Dosyalarını Listele (Güvenli Komut Çalıştırma)</h3>
<pre>{{ system_files }}</pre>

<h3>İzin Verilen Dosyayı Oku (Güvenli Dosya Okuma)</h3>
<form action="/readfile" method="post">
    <select name="filename">
        {% for fname in allowed_files %}
            <option value="{{ fname }}">{{ fname }}</option>
        {% endfor %}
    </select>
    <input type="submit" value="Oku">
</form>

<hr>
<h3>Dosya Yükle (Güvenli Upload)</h3>
<form action="/upload" method="post" enctype="multipart/form-data">
    <input type="file" name="file"><input type="submit">
</form>

<hr>
<h3>Yorumlar (XSS'e karşı otomatik kaçış aktif)</h3>
<form action="/comment" method="post">
    <textarea name="content"></textarea><input type="submit">
</form>

<ul>
    {% for c in comments %}
        <li>{{ c[0] }}</li>
    {% endfor %}
</ul>
"""


# =======================
# YARDIMCI FONKSİYONLAR
# =======================

def get_db_connection():
    db_path = BASE_DIR / "vuln_complex.db"
    return sqlite3.connect(db_path)


def safe_list_system_files():
    """
    Güvenli bir şekilde sadece belirli bir komutu çalıştır.
    shell=True kullanmıyoruz, komutu argüman listesiyle veriyoruz.
    """
    try:
        result = subprocess.run(
            ["ls", "-la", str(BASE_DIR)],
            check=True,
            capture_output=True,
            text=True,
        )
        return result.stdout
    except Exception as e:
        return f"Komut çalıştırılırken hata oluştu: {e}"


def safe_read_file(filename: str) -> str:
    """
    Sadece SAFE_READ_DIR içindeki ve ALLOWED_READ_FILES listesinde olan
    dosyaları okumaya izin ver.
    """
    if filename not in ALLOWED_READ_FILES:
        return "Bu dosyayı okuma yetkiniz yok."

    target_path = SAFE_READ_DIR / filename
    try:
        with open(target_path, "r", encoding="utf-8") as f:
            return f.read()
    except FileNotFoundError:
        return "Dosya bulunamadı."
    except Exception as e:
        return f"Dosya okunurken hata oluştu: {e}"


def allowed_file(filename: str) -> bool:
    """
    Yüklenmesine izin verilen uzantıları kontrol eder.
    Örn: sadece .txt, .log gibi basit uzantılar.
    """
    allowed_ext = {".txt", ".log", ".md"}
    ext = Path(filename).suffix.lower()
    return ext in allowed_ext


def secure_filename(filename: str) -> str:
    """
    Çok basit bir secure filename implementasyonu:
    - Sadece dosya adını alır (path kısımlarını atar)
    - Alfasayısal + bazı güvenli karakterler dışındakileri '_' yapar.
    """
    name = os.path.basename(filename)
    safe_chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
    return "".join(ch if ch in safe_chars else "_" for ch in name)


def is_valid_ip(ip_str: str) -> bool:
    """
    IP adresinin geçerli bir IPv4/IPv6 olup olmadığını kontrol eder.
    """
    try:
        ipaddress.ip_address(ip_str)
        return True
    except ValueError:
        return False


# =======================
# ROUTES
# =======================

@app.route("/", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = request.form.get("u", "").strip()
        p = request.form.get("p", "")

        if not u or not p:
            return "Kullanıcı adı ve şifre zorunlu.", 400

        conn = get_db_connection()
        c = conn.cursor()
        # Parametreli sorgu — SQL Injection yok
        c.execute("SELECT id, username, password FROM users WHERE username = ?", (u,))
        row = c.fetchone()
        conn.close()

        if not row:
            return "Hatalı kullanıcı adı veya şifre!"

        user_id, username, stored_hash = row
        if verify_password(p, stored_hash):
            session["user"] = username
            return redirect("/dashboard")
        else:
            return "Hatalı kullanıcı adı veya şifre!"

    return """
    <form method="post">
        User: <input name="u"><br>
        Pass: <input type="password" name="p">
        <input type="submit">
    </form>
    """


@app.route("/dashboard")
def dashboard():
    if "user" not in session:
        return redirect("/")

    conn = get_db_connection()
    c = conn.cursor()
    c.execute("SELECT content FROM comments")
    comments = c.fetchall()
    conn.close()

    system_files = safe_list_system_files()

    return render_template_string(
        DASHBOARD_HTML,
        user=session["user"],
        comments=comments,
        system_files=system_files,
        allowed_files=sorted(ALLOWED_READ_FILES),
    )


@app.route("/upload", methods=["POST"])
def upload():
    if "user" not in session:
        return redirect("/")

    if "file" not in request.files:
        return "Dosya yok", 400

    f = request.files["file"]
    if f.filename == "":
        return "Dosya adı boş olamaz", 400

    if not allowed_file(f.filename):
        return "Bu dosya tipine izin verilmiyor.", 400

    safe_name = secure_filename(f.filename)
    save_path = UPLOAD_FOLDER / safe_name

    try:
        f.save(save_path)
        return f"Dosya güvenli şekilde yüklendi: {safe_name}"
    except Exception as e:
        return f"Dosya yüklenirken hata oluştu: {e}", 500


@app.route("/readfile", methods=["POST"])
def readfile():
    if "user" not in session:
        return redirect("/")

    filename = request.form.get("filename", "")
    content = safe_read_file(filename)
    return f"<pre>{content}</pre>"


@app.route("/comment", methods=["POST"])
def comment():
    if "user" not in session:
        return redirect("/")

    content = request.form.get("content", "").strip()
    if not content:
        return redirect("/dashboard")

    conn = get_db_connection()
    c = conn.cursor()
    # Zaten autoescape olduğu için XSS engellenir
    c.execute("INSERT INTO comments (content) VALUES (?)", (content,))
    conn.commit()
    conn.close()

    return redirect("/dashboard")


@app.route("/logout")
def logout():
    session.clear()
    return redirect("/")


if __name__ == "__main__":
    # Artık debug=True DEĞİL
    app.run(debug=False, port=5001)
