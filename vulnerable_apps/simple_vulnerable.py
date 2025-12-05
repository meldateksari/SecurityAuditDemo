#### 📄 Dosya: `vulnerable_apps/simple_vulnerable.py`

import sqlite3
import subprocess
from flask import Flask, request, render_template_string

app = Flask(__name__)

# Veritabanı kurulumu
def init_db():
    conn = sqlite3.connect('vuln_simple.db')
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
    <h1>Zafiyetli Uygulama (Basit)</h1>
    <ul>
        <li><a href="/login">SQL Injection (Login)</a></li>
        <li><a href="/ping">Command Injection (Ping)</a></li>
        <li><a href="/hello?name=Hack">XSS (Reflected)</a></li>
    </ul>
    '''

# [AÇIK 1] SQL Injection: Kullanıcı girdisi temizlenmeden sorguya ekleniyor.
@app.route('/login', methods=['GET', 'POST'])
def login():
    msg = ""
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        conn = sqlite3.connect('vuln_simple.db')
        c = conn.cursor()
        
        # HATA: String birleştirme (+) kullanımı
        query = "SELECT * FROM users WHERE username = '" + username + "' AND password = '" + password + "'"
        try:
            c.execute(query)
            user = c.fetchone()
            msg = f"Giriş Başarılı! ID: {user[0]}" if user else "Hatalı Giriş"
        except Exception as e:
            msg = str(e)
        conn.close()
    
    return f'''
        <h2>Login</h2>
        <form method="post">User: <input name="username"><br>Pass: <input name="password"><br><input type="submit"></form>
        <p>{msg}</p>
    '''

# [AÇIK 2] Command Injection: shell=True ve kontrolsüz girdi.
@app.route('/ping', methods=['GET', 'POST'])
def ping():
    output = ""
    if request.method == 'POST':
        ip = request.form['ip']
        try:
            # HATA: Kullanıcı "; ls" yazarsa komut çalışır.
            output = subprocess.check_output("ping -c 1 " + ip, shell=True, encoding='utf-8')
        except Exception as e:
            output = str(e)
    return f'''
        <h2>Ping</h2>
        <form method="post">IP: <input name="ip"><input type="submit"></form>
        <pre>{output}</pre>
    '''

# [AÇIK 3] XSS: Girdi escape edilmeden ekrana basılıyor.
@app.route('/hello')
def hello():
    name = request.args.get('name', 'Misafir')
    # HATA: render_template_string kullanımı
    return render_template_string(f"<h2>Merhaba, {name}!</h2>")

if __name__ == '__main__':
    app.run(debug=True, port=5000)