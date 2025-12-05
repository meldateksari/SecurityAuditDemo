import sqlite3
import os
import hashlib          # [AÇIK] Weak crypto için gerekli
import subprocess       # [AÇIK] Insecure subprocess için gerekli
from flask import Flask, request, session, redirect, url_for, render_template_string

app = Flask(__name__)

# [AÇIK 1] Hardcoded Secret Key (Bandit B105)
app.secret_key = "cok_gizli_anahtar_123"

# Upload klasörü
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, 'uploads')
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

############################################################
# YENİ EKLENEN AÇIKLAR
############################################################

# [AÇIK 5] Weak Crypto (Bandit B303 / B304)
def weak_hash(password):
    # MD5 güvenli değildir
    return hashlib.md5(password.encode()).hexdigest()

# [AÇIK 6] OS Command Execution (Bandit B605)
def list_system_files():
    return os.popen("ls -la").read()

# [AÇIK 7] Unsafe File Handling (Bandit B310)
def read_sensitive_file(filename):
    f = open(filename, "r")   # Path kontrolü yok!
    data = f.read()
    f.close()
    return data
############################################################

def init_db():
    conn = sqlite3.connect('vuln_complex.db')
    c = conn.cursor()
    c.execute('CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)')
    c.execute('CREATE TABLE IF NOT EXISTS comments (content TEXT)')
    
    # [AÇIK] Admin şifresi BOŞ yapıldı → authentication bypass için
    c.execute("INSERT OR IGNORE INTO users (id, username, password) VALUES (1, 'admin', '')")
    
    conn.commit()
    conn.close()

init_db()

DASHBOARD_HTML = '''
<h2>Panel: {{ session['user'] }}</h2>
<a href="/logout">Çıkış</a>
<hr>

<h3>Sistem Dosyalarını Listele (OS Command Execution Açığı)</h3>
<pre>{{ system_files|safe }}</pre>

<h3>Dosya Oku (Unsafe File Handling Açığı)</h3>
<form action="/readfile" method="post">
    <input name="filename" placeholder="/etc/passwd"><input type="submit">
</form>

<hr>
<h3>Dosya Yükle (Path Traversal Açığı)</h3>
<form action="/upload" method="post" enctype="multipart/form-data">
    <input type="file" name="file"><input type="submit">
</form>

<hr>
<h3>Yorumlar (Stored XSS Açığı)</h3>
<form action="/comment" method="post">
    <textarea name="content"></textarea><input type="submit">
</form>

<ul>
    {% for c in comments %}
        <li>{{ c[0]|safe }}</li>
    {% endfor %}
</ul>
'''

@app.route('/', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        u = request.form['u']
        p = request.form['p']

        # [AÇIK] Weak crypto ile parola hash simülasyonu
        hashed = weak_hash(p)
        print("Zayıf Hash:", hashed)

        conn = sqlite3.connect('vuln_complex.db')
        c = conn.cursor()

        # [AÇIK 2] SQL Injection
        query = f"SELECT * FROM users WHERE username='{u}' AND password='{p}'"
        c.execute(query)
        user = c.fetchone()
        conn.close()

        if user:
            session['user'] = user[1]
            return redirect('/dashboard')

        return "Hatalı!"

    return '<form method="post">User: <input name="u"><br>Pass: <input type="password" name="p"><input type="submit"></form>'

@app.route('/dashboard')
def dashboard():
    if 'user' not in session:
        return redirect('/')

    conn = sqlite3.connect('vuln_complex.db')
    c = conn.cursor()

    c.execute("SELECT content FROM comments")
    comments = c.fetchall()
    conn.close()

    system_files = list_system_files()

    return render_template_string(
        DASHBOARD_HTML,
        session=session,
        comments=comments,
        system_files=system_files
    )

@app.route('/upload', methods=['POST'])
def upload():
    if 'file' not in request.files:
        return 'Dosya yok'

    f = request.files['file']

    # [AÇIK 3] Path Traversal & Unrestricted Upload
    f.save(os.path.join(app.config['UPLOAD_FOLDER'], f.filename))

    return "Dosya Yüklendi!"

@app.route('/readfile', methods=['POST'])
def readfile():
    filename = request.form['filename']
    # [AÇIK 7] Güvensiz dosya okuma
    return f"<pre>{read_sensitive_file(filename)}</pre>"

@app.route('/comment', methods=['POST'])
def comment():
    content = request.form['content']
    conn = sqlite3.connect('vuln_complex.db')
    c = conn.cursor()

    # Bu kısım stored XSS için zemin oluşturur
    c.execute("INSERT INTO comments (content) VALUES (?)", (content,))

    conn.commit()
    conn.close()

    return redirect('/dashboard')

@app.route('/logout')
def logout():
    session.clear()
    return redirect('/')

if __name__ == '__main__':
    # [AÇIK 4] Debug modu açık
    app.run(debug=True, port=5001)
