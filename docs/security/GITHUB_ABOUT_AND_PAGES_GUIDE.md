# GitHub "About" Optimization & GitHub Pages Activation Guide

Tài liệu này cung cấp bộ cấu hình chuẩn hóa để tối ưu phần **About** trên thanh bên phải của GitHub Repository (`nhdinhdev03/spring-security-jwt-auth`) và kích hoạt trang **Interactive Security Verification Lab** trên GitHub Pages (`https://nhdinhdev03.github.io/spring-security-jwt-auth/`).

---

## 1. Bộ thông tin chuẩn cho mục GitHub "About" (Ready-to-Paste)

Mở trang chủ repository `https://github.com/nhdinhdev03/spring-security-jwt-auth` → nhấn biểu tượng bánh răng (**Edit repository details**) ở góc phải mục **About** và dán các giá trị sau:

### Description (≤ 350 ký tự)

**Phương án 1 — Quốc tế / Chuẩn Enterprise (257 ký tự — Khuyên dùng):**
```text
Enterprise-hardened Spring Boot 3.5 & Spring Security 6 stateless JWT auth service: HS256 dual-key rotation, SHA-256 refresh family replay revocation, OTP/login brute-force lockout, RBAC/Anti-IDOR, CycloneDX 1.6 SBOM, 61 security tests & live WebCrypto lab.
```

**Phương án 2 — Song ngữ Việt–Anh ngắn gọn (254 ký tự):**
```text
Dịch vụ xác thực Spring Boot 3.5 & Spring Security 6 JWT chuẩn Enterprise: xoay vòng khóa HS256, thu hồi chuỗi Refresh Token SHA-256 khi replay, chống brute-force OTP/Login, RBAC/Anti-IDOR, SBOM CycloneDX 1.6, 61 security tests & Lab kiểm thử trực tuyến.
```

### Website URL
```text
https://nhdinhdev03.github.io/spring-security-jwt-auth/
```
*(Hoặc tích chọn ô **Use your GitHub Pages website** sau khi bật GitHub Pages).*

### 12 Curated GitHub Topics (Dán lần lượt vào ô Topics)

```text
spring-boot
spring-security
jwt-authentication
refresh-token-rotation
rbac
application-security
devsecops
cyclonedx-sbom
penetration-testing
java-17
openapi3
security-engineering
```

| STT | Topic | Mục đích định vị tìm kiếm |
| :-: | :--- | :--- |
| 1 | `spring-boot` | Hệ sinh thái Spring Boot 3.5.x |
| 2 | `spring-security` | Xác thực & phân quyền Spring Security 6 |
| 3 | `jwt-authentication` | Kiến trúc Stateless Access JWT (HS256, claim pinning, key rotation) |
| 4 | `refresh-token-rotation` | Single-use SHA-256 Refresh Token Rotation & Family Reuse Detection |
| 5 | `rbac` | Phân quyền 5 vai trò (`ADMIN`, `USER`, `MANAGER`, `SUPPLIER`, `STAFF`) |
| 6 | `application-security` | Phòng vệ OWASP API Top 10 (Anti-IDOR, BOPLA, Rate Limit, CSP/HSTS) |
| 7 | `devsecops` | Pipeline CI/CD SHA-pinned 5 trạng thái (`security-gate.yml`) |
| 8 | `cyclonedx-sbom` | Quản trị chuỗi cung ứng phần mềm & SBOM CycloneDX 1.6 |
| 9 | `penetration-testing` | Bộ 61 kiểm thử tự động (`36 PT-*` + `22 W1..W4` + `3 E2E`) |
| 10 | `java-17` | Chuẩn runtime LTS JDK 17 |
| 11 | `openapi3` | Tài liệu hóa hợp đồng REST qua `springdoc-openapi` |
| 12 | `security-engineering` | Framework kỹ thuật bảo mật tái sử dụng `skills/security-engineering` v2.0.0 |

### Tùy chọn hiển thị ở Sidebar ("Include in the home page")
- [x] **Releases** (Hiển thị phiên bản phát hành)
- [x] **Deployments / Environments** (Hiển thị trạng thái `github-pages` xanh trực tiếp ở cột phải)
- [ ] **Packages** *(Bỏ chọn nếu repo không publish Maven package lên GitHub Packages để giao diện gọn gàng)*

---

## 2. Kích hoạt GitHub Pages trong 3 cú nhấp chuột (GitHub UI)

Workflow triển khai tự động đã được cấu hình sẵn tại [deploy-pages.yml](.github/workflows/deploy-pages.yml) với quyền tối thiểu (`contents: read`, `pages: write`, `id-token: write`) và ghim 100% commit SHA 40 ký tự.

1. Truy cập **Settings** của repository trên GitHub → chọn mục **Pages** ở menu bên trái.
2. Tại phần **Build and deployment** → mục **Source**, đổi từ `Deploy from a branch` sang **`GitHub Actions`**.
3. Ngay khi nhánh `main` có commit mới (hoặc vào tab **Actions** → chọn **Deploy Interactive Security Lab to GitHub Pages** → nhấn **Run workflow**), trang lab sẽ tự động xuất bản tại:
   - **`https://nhdinhdev03.github.io/spring-security-jwt-auth/`**

---

## 3. Tự động hóa bằng 1 dòng lệnh (CLI / PowerShell API)

Nếu bạn đã đăng nhập GitHub CLI (`gh auth login`) hoặc có Personal Access Token lưu trong biến môi trường `$env:GITHUB_TOKEN` (quyền `repo` / `Administration: Read & Write` + `Pages: Read & Write`), bạn có thể cập nhật toàn bộ mục **About**, **12 Topics** và **kích hoạt GitHub Pages** chỉ với một lệnh duy nhất:

### Cách A — Dùng GitHub CLI (`gh`)

```powershell
gh repo edit nhdinhdev03/spring-security-jwt-auth --description "Enterprise-hardened Spring Boot 3.5 & Spring Security 6 stateless JWT auth service: HS256 dual-key rotation, SHA-256 refresh family replay revocation, OTP/login brute-force lockout, RBAC/Anti-IDOR, CycloneDX 1.6 SBOM, 61 security tests & live WebCrypto lab." --homepage "https://nhdinhdev03.github.io/spring-security-jwt-auth/" --add-topic "spring-boot,spring-security,jwt-authentication,refresh-token-rotation,rbac,application-security,devsecops,cyclonedx-sbom,penetration-testing,java-17,openapi3,security-engineering"; gh api --method POST repos/nhdinhdev03/spring-security-jwt-auth/pages -f build_type=workflow
```
*(Nếu GitHub Pages đã từng bật trước đó, thay `POST` ở lệnh cuối bằng `PUT`)*

### Cách B — Dùng Windows PowerShell 5.1 (`Invoke-RestMethod`, không cần cài `gh`)

> **Nguyên tắc bảo mật:** Chỉ truyền token qua biến môi trường phiên làm việc `$env:GITHUB_TOKEN = "<YOUR_GITHUB_PAT>"` — tuyệt đối không ghi cứng token vào script hay commit lên Git.

```powershell
$h = @{ Authorization = "Bearer $env:GITHUB_TOKEN"; Accept = "application/vnd.github+json"; "X-GitHub-Api-Version" = "2022-11-28" }; $repo = "https://api.github.com/repos/nhdinhdev03/spring-security-jwt-auth"; Invoke-RestMethod -Method Patch -Uri $repo -Headers $h -ContentType "application/json" -Body (@{ description = "Enterprise-hardened Spring Boot 3.5 & Spring Security 6 stateless JWT auth service: HS256 dual-key rotation, SHA-256 refresh family replay revocation, OTP/login brute-force lockout, RBAC/Anti-IDOR, CycloneDX 1.6 SBOM, 61 security tests & live WebCrypto lab."; homepage = "https://nhdinhdev03.github.io/spring-security-jwt-auth/" } | ConvertTo-Json); Invoke-RestMethod -Method Put -Uri "$repo/topics" -Headers $h -ContentType "application/json" -Body (@{ names = @("spring-boot","spring-security","jwt-authentication","refresh-token-rotation","rbac","application-security","devsecops","cyclonedx-sbom","penetration-testing","java-17","openapi3","security-engineering") } | ConvertTo-Json); try { Invoke-RestMethod -Method Post -Uri "$repo/pages" -Headers $h -ContentType "application/json" -Body '{"build_type":"workflow"}' } catch { Invoke-RestMethod -Method Put -Uri "$repo/pages" -Headers $h -ContentType "application/json" -Body '{"build_type":"workflow"}' }
```

---

## 4. Kết nối GitHub Pages với Backend Spring Boot Local (Tab 3 Live Probe)

- **Tab 1, Tab 2 và Tab 4** trên `https://nhdinhdev03.github.io/spring-security-jwt-auth/` hoạt động **100% độc lập ngay trên trình duyệt** bằng chuẩn mật mã `Web Crypto SubtleCrypto (HMAC-SHA256 & SHA-256)` — người xem và reviewer không cần cài Java hay chạy server vẫn kiểm thử đầy đủ mọi kịch bản tấn công & phòng thủ.
- **Tab 3 (Live Spring Boot HTTP Security Probe)** cho phép kết nối tới một instance Spring Boot thật để kiểm tra HTTP status, độ trễ và Security Headers thực tế:
  - Khi chạy backend ở máy cá nhân để kết nối từ `https://nhdinhdev03.github.io`, hãy thêm origin GitHub Pages vào danh sách cho phép CORS:
    ```powershell
    $env:CORS_ALLOWED_ORIGINS = "http://localhost:3000,http://localhost:8081,https://nhdinhdev03.github.io"
    cd Spring-Security-JWT
    .\mvnw.cmd spring-boot:run -Dspring-boot.run.profiles=dev
    ```
  - *Lưu ý trình duyệt:* Một số trình duyệt chặn Mixed Content (`https://*.github.io` gọi `http://localhost:8081`) trừ khi cho phép loopback local network access, hoặc bạn có thể mở trực tiếp file `docs/index.html` ở local / kết nối tới API staging qua `https://`.
