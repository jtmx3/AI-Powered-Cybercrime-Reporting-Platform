# البنية التحتية المعزولة لمنظومة «وَثيق» (VPC + Nginx WAF + HashiCorp Vault KMS + ClamAV)

هذا المجلد يطبّق عملياً **المرحلة الأولى (Network & Infrastructure)** و**المرحلة الثانية (KMS — HashiCorp Vault)** وتكامل **ClamAV** من خطة التحصين الأمني.

---

## 1. معمارية العزل الشبكي (VPC Segmentation)

| الشبكة | الخصائص الأمنية | الخدمات الموجودة بداخلها |
|---|---|---|
| **`public_edge`** | متصلة بالخارج — المنفذ `443` (TLS 1.3) و`80` (إعادة توجيه فقط) | `nginx-waf` فقط |
| **`private_backend`** | `internal: true` (**معزولة تماماً عن الإنترنت وبدون أي Ports مكشوفة!**) | `wathiq-web` + `sqlserver` + `vault` + `clamav` |

---

## 2. التشغيل السريع (على Windows PowerShell أو Linux)

### أ) توليد شهادة TLS 1.3 لـ Nginx WAF (مرة واحدة فقط):
- على Windows PowerShell:
  ```powershell
  .\infra\nginx\Generate-DevCert.ps1
  ```
- على Linux/macOS:
  ```bash
  chmod +x infra/nginx/generate-dev-cert.sh && ./infra/nginx/generate-dev-cert.sh
  ```

### ب) تشغيل كامل منظومة الحماية (WAF + Vault KMS + SQL المعزول + التطبيق):
```powershell
docker compose -f infra/docker-compose.security.yml up -d --build
```

*(لتفعيل محرك فحص الفيروسات **ClamAV** أيضاً، أضف `--profile av` واضبط `WATHIQ_CLAMAV_ENABLED=true`):*
```powershell
$env:WATHIQ_CLAMAV_ENABLED="true"
docker compose -f infra/docker-compose.security.yml --profile av up -d --build
```

---

## 3. اختبارات إثبات الجاهزية أمام لجنة المناقشة (Live Proof)

1. **إثبات عمل جدار الحماية الناري (WAF — صد SQLi / XSS / Scanners بـ `403` قبل وصولها للتطبيق):**
   ```bash
   # محاولة SQL Injection -> 403 Forbidden من Nginx WAF
   curl -sk -o /dev/null -w "SQLi -> HTTP %{http_code}\n" "https://localhost/?id=1%20UNION%20SELECT%201,2"

   # محاولة XSS -> 403 Forbidden
   curl -sk -o /dev/null -w "XSS -> HTTP %{http_code}\n" "https://localhost/?q=<script>alert(1)</script>"

   # محاولة فحص بأداة sqlmap -> 403 Forbidden
   curl -sk -A "sqlmap/1.8" -o /dev/null -w "sqlmap -> HTTP %{http_code}\n" "https://localhost/"
   ```
2. **إثبات فرض TLS 1.3 فقط (منع MitM / Downgrade):**
   ```bash
   # يجب أن ينجح على TLS 1.3
   curl -skI --tlsv1.3 --tls-max 1.3 https://localhost/

   # يجب أن يُرفض على TLS 1.2
   curl -skI --tlsv1.2 --tls-max 1.2 https://localhost/
   ```
3. **إثبات عزل قاعدة البيانات (VPC Isolation):**
   - افحص المنافذ المكشوفة عبر `docker compose -f infra/docker-compose.security.yml ps`:
   - فقط `wathiq-nginx-waf` يكشف `80/443`. أما `wathiq-sqlserver` (`1433`) و`wathiq-vault-kms` (`8200`) و`wathiq-web` (`8080`) **بلا أي منفذ مكشوف للخارج**.
4. **إثبات عمل HashiCorp Vault KMS:**
   ```bash
   docker logs wathiq-web | grep "ACCP KMS"
   # النتيجة المتوقعة:
   # ACCP KMS: Successfully loaded 256-bit master key from HashiCorp Vault (vault-v1).
   ```
