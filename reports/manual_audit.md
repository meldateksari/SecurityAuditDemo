# Manuel Güvenlik Denetim Raporu

**Tarih:** [Bugünün Tarihi]
**Denetçi:** [Adınız]
**Uygulama:** Security Audit Demo App

---

## 1. Tespit Edilen Zafiyetler

### 1.1 SQL Injection (Kritik)
* **Konum:** `/login` sayfası (POST isteği)
* **Kanıt (PoC):** Kullanıcı adı alanına `' OR '1'='1` girildiğinde şifresiz giriş yapılabiliyor.
* **Etki:** Saldırgan, admin yetkisiyle sisteme giriş yapabilir.

### 1.2 Command Injection (Kritik)
* **Konum:** `/ping` sayfası
* **Kanıt (PoC):** IP alanına `127.0.0.1; dir` (veya `ls`) yazıldığında sunucu dosyaları listeleniyor.
* **Etki:** Sunucuda kod çalıştırma (RCE) riski.

### 1.3 Stored XSS (Yüksek)
* **Konum:** `/comment` ve `/dashboard`
* **Kanıt (PoC):** Yorum alanına `<script>document.body.style.backgroundColor = "red";</script>` yazıldığında, sayfayı ziyaret eden herkes uyarı görüyor.
* **Etki:** Kullanıcı oturumlarının (cookie) çalınması.

---

## 2. Doğrulama (Retest)
Güvenli versiyonlarda (`secure_apps/`) yapılan testler:

* [x] SQL Injection denemesi başarısız oldu (Hatalı giriş uyarısı alındı).
* [x] Ping alanında `;` karakteri engellendi.
* [x] XSS kodları ekrana sadece metin olarak basıldı, çalışmadı.4