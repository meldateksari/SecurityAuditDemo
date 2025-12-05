import sqlite3
import subprocess
import shlex
from flask import Flask, request, escape

app = Flask(__name__)

def init_db():
    conn = sqlite3.connect('secure_simple.db')
    c = conn.cursor()
    c.execute('DROP TABLE IF EXISTS users')
    c.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT)')
    c.execute("INSERT INTO users (username, password) VALUES ('admin', 'secret123')")
    conn.commit()
    conn.close()

init_db()

@app.route('/')
def index():
    return '''
    <h1>Güvenli Uygulama</h1>
    <ul>
        <li><a href="/login">Güvenli Login</a></li>
        <li><a href="/ping">Güvenli Ping</a></li>
        <li><a href="/hello?name=Test">Güvenli XSS Testi</a></li>
    </ul>
    '''

# [DÜZELTME 1] Parametreli Sorgu (SQLi Önlemi)
@app.route('/login', methods=['GET', 'POST'])
def login():
    msg = ""
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        conn = sqlite3.connect('secure_simple.db')
        c = conn.cursor()
        
        # ÇÖZÜM: Placeholders (?) kullanımı
        query = "SELECT * FROM users WHERE username = ? AND password = ?"
        c.execute(query, (username, password))
        user = c.fetchone()
        conn.close()
        
        if user:
            msg = "Giriş Başarılı!"
        else:
            msg = "Hatalı Giriş"
            
    return f'<form method="post">User: <input name="username"><br>Pass: <input type="password" name="password"><input type="submit"></form><p>{msg}</p>'

# [DÜZELTME 2] Güvenli Komut Çalıştırma
@app.route('/ping', methods=['GET', 'POST'])
def ping():
    output = ""
    if request.method == 'POST':
        ip = request.form['ip']
        # ÇÖZÜM: shell=False ve shlex kullanımı (ya da IP validasyonu)
        command = ["ping", "-c", "1", ip]
        
        # Basit bir IP kontrolü (Sadece rakam ve nokta)
        if all(c.isdigit() or c == '.' for c in ip):
            try:
                output = subprocess.check_output(command, encoding='utf-8')
            except Exception:
                output = "Ping hatası"
        else:
            output = "Geçersiz IP formatı!"
            
    return f'<form method="post">IP: <input name="ip"><input type="submit"></form><pre>{output}</pre>'

# [DÜZELTME 3] XSS Önlemi (Escape)
@app.route('/hello')
def hello():
    name = request.args.get('name', 'Misafir')
    # ÇÖZÜM: escape fonksiyonu kullanımı
    safe_name = escape(name)
    return f"<h2>Merhaba, {safe_name}!</h2>"

if __name__ == '__main__':
    app.run(debug=False, port=5002)