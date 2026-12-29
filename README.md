# Spring Security JWT Authentication — Enterprise-Hardened Auth Service

<p align="left">
  <img src="https://img.shields.io/badge/Java-17-ED8B00?style=flat-square&logo=openjdk&logoColor=white" alt="Java 17" />
  <img src="https://img.shields.io/badge/Spring%20Boot-3.5.16-6DB33F?style=flat-square&logo=springboot&logoColor=white" alt="Spring Boot 3.5.16" />
  <img src="https://img.shields.io/badge/Spring%20Security-6%20%7C%20Stateless%20JWT-6DB33F?style=flat-square&logo=springsecurity&logoColor=white" alt="Spring Security 6" />
  <img src="https://img.shields.io/badge/JJWT-0.12.7-000000?style=flat-square&logo=jsonwebtokens&logoColor=white" alt="JJWT 0.12.7" />
  <img src="https://img.shields.io/badge/OpenAPI%203-springdoc%202.10.3-85EA2D?style=flat-square&logo=swagger&logoColor=black" alt="OpenAPI 3 springdoc 2.10.3" />
  <img src="https://img.shields.io/badge/CycloneDX-1.6%20SBOM-0A66C2?style=flat-square" alt="CycloneDX 1.6 SBOM" />
  <img src="https://img.shields.io/badge/Security%20Tests-61%20Passing-10B981?style=flat-square" alt="Security Tests: 61 Passing" />
  <a href="https://github.com/nhdinhdev03/spring-security-jwt-auth/actions/workflows/security-gate.yml"><img src="https://github.com/nhdinhdev03/spring-security-jwt-auth/actions/workflows/security-gate.yml/badge.svg?branch=main" alt="Enterprise Security Gate" /></a>
  <a href="https://github.com/nhdinhdev03/spring-security-jwt-auth/actions/workflows/deploy-pages.yml"><img src="https://github.com/nhdinhdev03/spring-security-jwt-auth/actions/workflows/deploy-pages.yml/badge.svg?branch=main" alt="Deploy GitHub Pages" /></a>
  <a href="https://nhdinhdev03.github.io/spring-security-jwt-auth/"><img src="https://img.shields.io/badge/Live%20Security%20Lab-GitHub%20Pages-38BDF8?style=flat-square&logo=githubpages&logoColor=white" alt="Live Security Lab: GitHub Pages" /></a>
</p>

> [!TIP]
> ### Live Interactive Security Verification Lab (Trải nghiệm trực tiếp trên trình duyệt — Không cần cài Java!)
> **[Mở Interactive Security Lab trên GitHub Pages → https://nhdinhdev03.github.io/spring-security-jwt-auth/](https://nhdinhdev03.github.io/spring-security-jwt-auth/)**
>
> Trực tiếp kiểm thử các cơ chế phòng thủ chuẩn Enterprise ngay trên trình duyệt bằng **Web Crypto API (`SubtleCrypto` HMAC-SHA256 & SHA-256)** hoặc kết nối trực tiếp tới backend Spring Boot của bạn:
> - **Tab 1 — Live Cryptographic JWT & Refresh Rotation Sandbox:** Ký/xác thực HS256 thật, tấn công `alg: none`, sửa payload `sub: admin`, nhầm lẫn `iss`/`aud`/`token_type`, xoay vòng Dual-Key không gián đoạn, và mô phỏng **Stolen Refresh Token Replay Family Revocation** (đánh dấu `revoked=true` toàn bộ chuỗi & tăng `ug`).
> - **Tab 2 — OTP Brute-Force, Lockout & Anti-IDOR Simulator:** Tự động hủy OTP ở lần sai thứ 5, khóa tạm Login `429 + Retry-After` giữ nguyên `Account.status=1`, chống liệt kê tài khoản bằng Dummy BCrypt, và chặn IDOR `/change-password` (`403 IDOR_ATTEMPT_BLOCKED`).
> - **Tab 3 — Live Spring Boot HTTP Probe:** Gửi chuỗi kiểm thử HTTP thực tế (`/actuator/health`, `/v3/api-docs`, `signup -> verify -> signin -> /users/me -> RBAC 403 -> refresh rotation -> logout revocation`) và soi Security Headers.
> - **Tab 4 — 61-Test Security Gate, SBOM & Skill v2.0.0 Matrix:** Tra cứu tương tác toàn bộ 61 kiểm thử tự động, chuỗi cung ứng CycloneDX 1.6 và framework tái sử dụng.

---

Dịch vụ xác thực & phân quyền tái sử dụng chuẩn doanh nghiệp xây dựng trên **Spring Boot 3.5.16**, **Spring Security 6**, **JJWT 0.12.7** và **JWT (JSON Web Token)** theo kiến trúc **stateless**, đóng gói dạng `jar`. Toàn bộ cấu hình (cổng, database, JWT/Dual-Key, SMTP, CORS, rate limit, public paths) đều được điều khiển qua biến môi trường, đi kèm **chế độ Dev Zero-Setup** (H2 in-memory) và **chế độ Prod Fail-Fast** (`ProductionSecurityValidator`).

- **Repository:** [nhdinhdev03/spring-security-jwt-auth](https://github.com/nhdinhdev03/spring-security-jwt-auth)
- **Live Security Lab:** [nhdinhdev03.github.io/spring-security-jwt-auth](https://nhdinhdev03.github.io/spring-security-jwt-auth/)
- **GitHub About & Pages Setup Guide:** [docs/security/GITHUB_ABOUT_AND_PAGES_GUIDE.md](docs/security/GITHUB_ABOUT_AND_PAGES_GUIDE.md)

---

## Tính năng & Lớp Phòng Thủ Bảo Mật (Waves 1–4)

- **Hardened Stateless Access JWT (`JJWT 0.12.7` · HS256):**
  - Ghim cứng thuật toán `HS256` (chặn tuyệt đối `alg: none` & algorithm swap `HS512`), bắt buộc khóa tối thiểu `>= 256-bit`, kiểm tra chặt `jti`, `iss`, `aud`, `exp` (`30s` clock skew), `token_type="access"`, giới hạn độ dài header `<= 4096` ký tự chống DoS, hỗ trợ **Zero-Downtime Dual-Key Rotation** (`JWT_SECRET` + `JWT_PREVIOUS_SECRET`), và thu hồi tức thời theo thế hệ phiên `ug` (user generation).
- **Single-Use SHA-256 Refresh Token Rotation & Family Reuse Detection:**
  - Sinh token 256-bit bằng `SecureRandom`, chỉ lưu băm **SHA-256** trong bảng `refreshtoken` (không bao giờ lưu plaintext). Xoay vòng nguyên tử (`markRevokedIfActive`). Nếu phát hiện tái sử dụng (replay) token đã tiêu thụ, hệ thống lập tức thu hồi **toàn bộ Refresh Token Family** (`revoked=true`) và tăng `TokenStore.ug` để vô hiệu hóa ngay Access JWT của kẻ tấn công.
- **OTP 6 chữ số Chống Brute-Force & Cô lập Mục đích:**
  - Sinh OTP bằng `SecureRandom` (`OtpUtil`), gắn chặt mục đích `VERIFY_ACCOUNT` hoặc `RESET_PASSWORD` (chặn dùng chéo), thời hạn mặc định `10 phút`, so sánh thời gian hằng (`MessageDigest.isEqual`), và tự động vô hiệu hóa (`active=false`) sau **5 lần nhập sai**.
- **Chống Brute-Force Login, Rate Limiting & Anti-Enumeration:**
  - `RateLimitFilter` giới hạn `10 req/phút/IP` cho nhóm OTP và `30 req/phút/IP` cho nhóm Auth (bỏ qua `X-Forwarded-For` giả mạo khi `TRUST_FORWARDED_HEADERS=false`). Sau **5 lần đăng nhập sai**, khóa tạm `15 phút` trả về `429 Too Many Requests` + `Retry-After` mà **không làm hỏng cờ `Account.status=1` trong DB**. Kiểm tra mật khẩu trước cờ trạng thái + chạy **Dummy BCrypt** cho tài khoản không tồn tại để triệt tiêu status/timing oracle.
- **Phân quyền RBAC 5 vai trò, Anti-IDOR & BOPLA Protection:**
  - Tự động seed `ADMIN`, `USER`, `MANAGER`, `SUPPLIER`, `STAFF` (`SecurityERole`). Khóa 5 endpoint quản trị và `/actuator/**` bằng `@PreAuthorize("hasRole('ADMIN')")`. Chặn IDOR đổi mật khẩu chéo tài khoản (`403` + audit log `IDOR_ATTEMPT_BLOCKED`), ẩn hoàn toàn `Account.password` & `Verifications.code` (`maskedCode: "******"`), giới hạn phân trang `MAX_PAGE_SIZE=200`.
- **Chuỗi cung ứng phần mềm & Cổng phát hành CI/CD 5 trạng thái:**
  - `maven-enforcer-plugin 3.6.2` (khóa HTTPS Maven Central, chỉ phụ thuộc bản release), `cyclonedx-maven-plugin 2.9.3` xuất **CycloneDX 1.6 SBOM**, `maven-wrapper.properties` ghim `distributionSha256Sum`, cùng toàn bộ GitHub Actions workflows ghim **40-char commit SHA** với quyền tối thiểu.

---

## Luồng xác thực & Xoay vòng Refresh Token (Sequence Diagram)

```mermaid
sequenceDiagram
    actor Client
    participant API as AuthController / UserController
    participant Sec as RateLimitFilter & AuthTokenFilter
    participant Store as TokenStore (ug & JTI)
    participant DB as H2 / SQL Server
    participant Mail as EmailUtil (SMTP / Dev Log)

    Client->>API: POST /api/auth/signup (id, email, password)
    API->>DB: Save Account (verified=false) & OTP (purpose=VERIFY_ACCOUNT, attempts=0)
    API->>Mail: Send 6-digit CSPRNG OTP (or log INFO / return otp in dev)
    API-->>Client: 200 MessageResponse (Cache-Control: no-store)

    Client->>API: POST /api/auth/verify-account (id/email, otp)
    API->>DB: Constant-time OTP check (max 5 attempts -> active=false) & verified=true
    API-->>Client: 200 Account verified

    Client->>API: POST /api/auth/signin (id/email/phone, password)
    API->>API: Check 429 lockout -> BCrypt (or dummyPasswordHash) -> status/verified
    API->>DB: Issue 256-bit RT_1 (store SHA-256 hash + familyId)
    API->>Store: Mint HS256 Access JWT (jti, iss, aud, token_type="access", ug)
    API-->>Client: 200 JwtResponseDTO (token, refreshToken=RT_1, roles)

    Client->>Sec: GET /users/me (Authorization: Bearer JWT)
    Sec->>Store: Verify HS256 (current/previous key), claims & token.ug == active ug
    Sec->>API: Authenticated UserDetailsImpl
    API-->>Client: 200 UserDto

    Client->>API: POST /api/auth/refreshtoken (RT_1)
    API->>DB: Lookup SHA-256(RT_1) -> Atomic markRevokedIfActive(RT_1)
    alt Normal Rotation (RT_1 active)
        API->>DB: Issue rotated RT_2 (same familyId, SHA-256 hash)
        API-->>Client: 200 TokenRefreshResponse (new accessToken, new RT_2)
    else Stolen Token Replay Detected (RT_1 already revoked)
        API->>DB: revokeAllActiveByAccountId (mark ENTIRE family revoked=true)
        API->>Store: revokeAllUserTokens (increment ug -> kills attacker JWTs!)
        API-->>Client: 403 TokenRefreshException (zero token leakage)
    end

    Client->>API: POST /api/auth/logout (Authorization: Bearer JWT)
    API->>Store: Revoke JTI & increment user generation (ug++)
    API->>DB: Delete RefreshTokens by accountId
    API-->>Client: 200 Logged out successfully
```

> **Lưu ý mở rộng đa node (`TokenStore` & `RateLimitService`):** Trạng thái thu hồi JWT (`TokenStore`) và bộ đếm giới hạn tốc độ (`RateLimitService`) hiện dùng cấu trúc bộ nhớ trong (`ConcurrentHashMap`) để chạy Zero-Setup ngay lập tức. Khi triển khai nhiều replica production phía sau load balancer, hãy thay thế bằng Redis tập trung.

---

## Cài đặt & Chạy nhanh: Zero-Setup Dev Mode vs Fail-Fast Prod Mode

### Yêu cầu hệ thống
- **JDK 17+** (khuyến nghị Eclipse Temurin 17 LTS)
- **Maven 3.9+** (hoặc dùng sẵn Maven Wrapper `./mvnw` / `.\mvnw.cmd` đã ghim SHA-256 trong `Spring-Security-JWT/`)

### 1. Clone repository

```bash
git clone https://github.com/nhdinhdev03/spring-security-jwt-auth.git
cd spring-security-jwt-auth/Spring-Security-JWT
```

### 2. Chế độ Zero-Setup Dev Mode (H2 in-memory, không cần SQL Server/SMTP)

```bash
# Linux / macOS
./mvnw spring-boot:run -Dspring-boot.run.profiles=dev
```

```powershell
# Windows PowerShell
.\mvnw.cmd spring-boot:run -Dspring-boot.run.profiles=dev
```

Ở profile `dev` (`application-dev.properties`), `AUTH_OTP_EXPOSE_IN_DEV=true`: nếu `MAIL_HOST` để trống, mã OTP sẽ được ghi log `INFO` và trả kèm trong trường `otp` của JSON `MessageResponse` để kiểm thử tức thì.

### 3. Chế độ Fail-Fast Production Mode (`--spring.profiles.active=prod`)

Trong profile `prod` (`application-prod.properties` + `ProductionSecurityValidator.java`), ứng dụng áp dụng nguyên tắc **Fail-Closed** khi khởi động — tự động chặn startup bằng `IllegalStateException` nếu phát hiện bất kỳ cấu hình không an toàn nào:
- Dùng database nhúng `jdbc:h2:` hoặc tài khoản quản trị DB (`sa`, `root`, `admin`, `postgres`, `dbo`)
- `DB_PASSWORD` rỗng hoặc URL SQL Server thiếu `encrypt=true`
- `JWT_SECRET` rỗng, yếu (`< 32 bytes / 256-bit`), hoặc bật `JWT_ALLOW_EPHEMERAL_SECRET=true`
- `CORS_ALLOWED_ORIGINS` rỗng hoặc chứa wildcard `*`
- `AUTH_OTP_EXPOSE_IN_DEV=true` hoặc thiếu `MAIL_HOST` khi bật xác thực OTP
- Tự động tắt Swagger UI, `/v3/api-docs`, H2 Console và ẩn `/index.html` khỏi `APP_PUBLIC_PATHS`.

### 4. Build, Chạy 61 Security Tests & Xuất CycloneDX 1.6 SBOM

```bash
# Chạy toàn bộ 61 bài kiểm thử (36 PT-* + 22 Wave 1..4 + 3 E2E), đóng gói JAR & tạo target/bom.json
./mvnw -B clean package
```

---

## Công cụ kiểm thử & Trình diễn trực quan

| Giao diện | URL | Chức năng |
| :--- | :--- | :--- |
| **Live Interactive Security Lab (GitHub Pages)** | `https://nhdinhdev03.github.io/spring-security-jwt-auth/` | Chạy trực tiếp trên trình duyệt: WebCrypto HS256 JWT & Refresh Family Revocation Sandbox, OTP/Login Brute-Force & Anti-IDOR Simulator, Live HTTP Probe kết nối Spring Boot, và bảng tra cứu 61-Test Security Gate (`docs/index.html`) |
| **API Test Studio UI (Local Backend)** | `http://localhost:8081/` | Tự động đọc OpenAPI JSON, chạy luồng Auth mẫu với CSPRNG password, điền nhanh OTP & Refresh Token, copy `curl` (`src/main/resources/static/index.html`) |
| **Swagger UI** | `http://localhost:8081/swagger-ui/index.html` | Tài liệu tương tác OpenAPI 3 (`springdoc 2.10.3`) với security scheme `bearerAuth` |
| **OpenAPI JSON & Health** | `http://localhost:8081/v3/api-docs` · `/actuator/health` | Đặc tả OpenAPI 3 dạng JSON và endpoint health tối giản (`show-details=never`) |

---

## Cấu hình qua biến môi trường (Dev vs Prod)

Tất cả cấu hình nằm tại `Spring-Security-JWT/src/main/resources/application.properties` và ghi đè bằng profile `application-prod.properties` hoặc biến môi trường hệ điều hành. Tuyệt đối không commit secret thật vào Git.

| Biến môi trường | Mặc định (Dev) | Yêu cầu ở Prod (`prod`) | Mô tả |
| :--- | :--- | :--- | :--- |
| `SERVER_PORT` | `8081` | Tùy chọn | Cổng HTTP của dịch vụ |
| `APP_NAME` | `Auth Service` | Tùy chọn | Tên ứng dụng hiển thị trên OpenAPI & email OTP |
| `DB_URL` | `jdbc:h2:mem:authdb;DB_CLOSE_DELAY=-1` | **Bắt buộc** (cấm H2; SQL Server phải có `encrypt=true`) | JDBC connection URL |
| `DB_USERNAME` | `sa` | **Bắt buộc** tài khoản least-privilege (cấm `sa`/`root`/`admin`/`postgres`) | Tài khoản kết nối DB |
| `DB_PASSWORD` | *(rỗng)* | **Bắt buộc** (khác rỗng) | Mật khẩu DB từ Secret Manager |
| `DB_POOL_MAX_SIZE` / `MIN_IDLE` / `TIMEOUT_MS` | `20` / `5` / `20000` | Tinh chỉnh theo tải | Tham số HikariCP connection pool |
| `JPA_DDL_AUTO` | `update` | `validate` (mặc định prod) | Chế độ Hibernate schema DDL |
| `JWT_SECRET` | *(rỗng — sinh khóa tạm)* | **Bắt buộc** `>= 32 bytes` (Base64/UTF-8) | Khóa bí mật ký HS256 hiện tại (`kid="current"`) |
| `JWT_PREVIOUS_SECRET` | *(rỗng)* | Tùy chọn khi xoay vòng khóa | Khóa HS256 cũ cho Zero-Downtime Dual-Key Rotation |
| `JWT_ALLOW_EPHEMERAL_SECRET` | `true` | `false` (**bắt buộc**) | Cấm tự sinh khóa tạm ở production |
| `JWT_ISSUER` / `JWT_AUDIENCE` | `spring-security-jwt-auth` / `spring-security-jwt-clients` | Khớp cấu hình client | Claim `iss` và `aud` bắt buộc trên mọi Access JWT |
| `JWT_EXPIRATION_MS` | `900000` (`15 phút`) | `<= 900000` | Thời hạn Access Token (ms) |
| `JWT_REFRESH_EXPIRATION_MS` | `604800000` (`7 ngày`) | Tùy chính sách phiên | Thời hạn Refresh Token (ms) |
| `JWT_CLOCK_SKEW_SECONDS` | `30` | `<= 30` | Độ lệch đồng hồ cho phép khi kiểm tra `exp` |
| `JWT_REFRESH_ROTATION_ENABLED` | `true` | `true` | Bật xoay vòng Refresh Token 1 lần dùng & phát hiện replay |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:3000,http://localhost:8081` | **Bắt buộc** origin cụ thể (cấm `*`) | Danh sách origin được phép CORS (thêm `https://nhdinhdev03.github.io` nếu probe từ Pages) |
| `APP_PUBLIC_PATHS` | Bao gồm `/`, Swagger, `/actuator/health`, public auth | Chỉ `/actuator/health` & public auth endpoints | Danh sách đường dẫn public (không cần JWT) |
| `TRUST_FORWARDED_HEADERS` | `false` | Chỉ `true` sau reverse proxy tin cậy | Tin cậy `X-Forwarded-For` cho Rate Limiter |
| `AUTH_REQUIRE_VERIFICATION` | `true` | `true` | Bắt buộc xác thực OTP trước khi đăng nhập |
| `AUTH_OTP_EXPIRATION_MINUTES` / `AUTH_OTP_MAX_ATTEMPTS` | `10` / `5` | `<= 10` / `<= 5` | Thời hạn OTP (phút) và số lần sai tối đa trước khi hủy OTP |
| `AUTH_LOGIN_MAX_ATTEMPTS` / `AUTH_LOCKOUT_MINUTES` | `5` / `15` | `<= 5` / `>= 15` | Ngưỡng khóa tạm Login (`429 + Retry-After`) |
| `AUTH_DEFAULT_ROLE` | `USER` | `USER` | Vai trò mặc định gán khi tự đăng ký |
| `AUTH_OTP_EXPOSE_IN_DEV` | `false` (`true` ở `dev`) | `false` (**bắt buộc**) | Không bao giờ lộ OTP ra JSON ở production |
| `RATE_LIMIT_ENABLED` / `AUTH_RPM` / `OTP_RPM` | `true` / `30` / `10` | `true` | Giới hạn tốc độ yêu cầu theo IP |
| `MAIL_HOST` / `PORT` / `USERNAME` / `PASSWORD` | *(rỗng)* / `587` | **Bắt buộc** khi bật OTP | Máy chủ SMTP (`MAIL_SMTP_AUTH=true`, `STARTTLS=true`) |
| `SWAGGER_ENABLED` / `ACTUATOR_ENDPOINTS` | `true` / `health` | `false` / `health` | Tắt Swagger ở prod; chỉ mở `/actuator/health` không chi tiết |

Ví dụ cấu hình Production tối thiểu (placeholder):

```bash
export SPRING_PROFILES_ACTIVE="prod"
export DB_URL="jdbc:sqlserver://<DB_HOST>:1433;databaseName=<DB_NAME>;encrypt=true;trustServerCertificate=false"
export DB_USERNAME="<LEAST_PRIV_APP_USER>"
export DB_PASSWORD="<DB_SECRET_FROM_VAULT>"
export JWT_SECRET="<BASE64_256BIT_SECRET>"
export CORS_ALLOWED_ORIGINS="https://app.example.com"
export MAIL_HOST="smtp.example.com"
export MAIL_PORT="587"
export MAIL_USERNAME="<SMTP_USER>"
export MAIL_PASSWORD="<SMTP_APP_SECRET>"
```

---

## Danh sách 15 API Endpoints

Tất cả 15 endpoint được đối chiếu trực tiếp từ 5 controller (`AuthController`, `UserController`, `AccountAPI`, `AccountRoleAPI`, `VerificationsAPI`):

| # | Method | Đường dẫn | Quyền truy cập | Request Body / Params | Response & Phòng thủ bảo mật |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | `POST` | `/api/auth/signup` | Public | `id` (không chứa `@`), `email`, `password` (mạnh, 8–128 ký tự); tùy chọn `fullname`, `phone`, `gender`, `role` | `MessageResponse` — chặn nâng quyền role (`403` nếu không phải `ROLE_ADMIN`), chuẩn hóa email |
| 2 | `POST` | `/api/auth/verify-account` | Public | `id` (username/email), `otp` (`<= 12` ký tự) | `MessageResponse` — kiểm tra OTP hằng thời gian, sai 5 lần tự hủy `active=false` |
| 3 | `PUT` | `/api/auth/regenerate-otp` | Public | `email` | `MessageResponse` trung tính chống dò tài khoản (`404` enumeration), hủy OTP cũ |
| 4 | `POST` | `/api/auth/signin` | Public | `id` (username/SĐT/email), `password` | `JwtResponseDTO` (`token`, `refreshToken`, `roles`) — Dummy BCrypt chống timing oracle, khóa tạm `429 + Retry-After` |
| 5 | `POST` | `/api/auth/refreshtoken` | Public | `refreshToken` | `TokenRefreshResponse` — xoay vòng SHA-256 1 lần dùng; replay token cũ lập tức thu hồi cả Family & `ug++` (`403`) |
| 6 | `PUT` | `/api/auth/forgot-password` | Public | `email` | `MessageResponse` trung tính chống liệt kê email; gắn mục đích `RESET_PASSWORD` |
| 7 | `PUT` | `/api/auth/reset-password` | Public | `email`, `code`, `newPassword` | `MessageResponse` — đặt mật khẩu mới, thu hồi mọi JWT/Refresh cũ & gỡ khóa tạm Login |
| 8 | `PUT` | `/api/auth/change-password` | Authenticated (`Bearer JWT`) | `oldPassword`, `newPassword`, `confirmNewPassword` (tùy chọn `id`) | `MessageResponse` — chặn IDOR chéo tài khoản (`403 IDOR_ATTEMPT_BLOCKED`), thu hồi mọi phiên cũ |
| 9 | `POST` | `/api/auth/logout` | Authenticated (`Bearer JWT`) | Header `Authorization: Bearer <token>` | `MessageResponse` — thu hồi JTI, tăng `ug++` và xóa toàn bộ Refresh Token của tài khoản |
| 10 | `GET` | `/users/me` | Authenticated (`Bearer JWT`) | — | `UserDto` thông tin tài khoản hiện tại (ẩn password hash) |
| 11 | `GET` | `/api/auth/getAll` | `ROLE_ADMIN` | Query `page`, `size` (tối đa `200`) | `List<UserDto>` — chống BOPLA & giới hạn kích thước trang |
| 12 | `GET` | `/api/auth/{email}` | `ROLE_ADMIN` | Path variable `email` | `UserDto` hoặc `404` |
| 13 | `GET` | `/api/accounts/get/all` | `ROLE_ADMIN` | Query `page`, `size` (tối đa `200`) | `List<Account>` (`password` ẩn qua `@JsonIgnore`) |
| 14 | `GET` | `/api/accountRole/get/all` | `ROLE_ADMIN` | Query `page`, `size` (tối đa `200`) | `List<AccountRole>` |
| 15 | `GET` | `/api/verifications/get/all` | `ROLE_ADMIN` | Query `page`, `size` (tối đa `200`) | `List<Verifications>` (`code` ẩn qua `@JsonIgnore`, chỉ trả `maskedCode: "******"`) |

---

## Chương trình Bảo mật 4-Wave, 61 Kiểm thử & Chỉ mục Báo cáo

Hệ thống được thẩm định xuyên suốt **4 Wave** với **61 kiểm thử tự động JUnit 5** (`0` failures, `0` errors):

| Wave | Bộ kiểm thử / Phạm vi | Số lượng Test | Báo cáo & Tài liệu đối chiếu |
| :--- | :--- | :---: | :--- |
| **Baseline Pentest** | `SecurityPenetrationTest` (`PT-01..PT-36`): JWT forgery, Replay, OTP/Login brute-force, RBAC, BOPLA, SQLi, XSS, CORS, Headers | `36` | [SECURITY_TEST_RESULTS.md](docs/security/SECURITY_TEST_RESULTS.md) |
| **Wave 1 — AppSec & Fail-Fast** | `Wave1AppSecVerificationTest` (`W1-SEC-01..W1-EXP-01`): Secrets scan, Prod fail-fast validator, DB family revocation, IDOR, CSRF cookie-less | `11` | [SECRETS_AUDIT_REPORT.md](docs/security/SECRETS_AUDIT_REPORT.md) · [APPLICATION_HARDENING_REPORT.md](docs/security/APPLICATION_HARDENING_REPORT.md) |
| **Wave 2 — Supply Chain & SBOM** | `Wave2SupplyChainVerificationTest` (`W2-DEP-01`, `W2-GHA-01`, `W2-SBOM-01`, `W2-INT-01`): Boot 3.5.16, JJWT 0.12.7, Enforcer, CycloneDX 1.6 SBOM, 40-char SHA CI gate | `4` | [DEPENDENCY_SECURITY_REPORT.md](docs/security/DEPENDENCY_SECURITY_REPORT.md) · [SOFTWARE_SUPPLY_CHAIN_REPORT.md](docs/security/SOFTWARE_SUPPLY_CHAIN_REPORT.md) · [SBOM_REPORT.md](docs/security/SBOM_REPORT.md) · [sbom-cyclonedx.json](security-reports/sbom-cyclonedx.json) |
| **Wave 3 — Threat Model & Resilience** | `Wave3ResilienceVerificationTest` (`W3-DB-01`, `W3-BKP-01`, `W3-AUDIT-01`): Least-privilege DB DDL denial, AES-256-GCM encrypted backup & restore drill, Audit masking | `3` | [THREAT_MODEL.md](docs/security/THREAT_MODEL.md) · [INFRASTRUCTURE_HARDENING_CHECKLIST.md](docs/security/INFRASTRUCTURE_HARDENING_CHECKLIST.md) · [RANSOMWARE_RECOVERY_PLAN.md](docs/security/RANSOMWARE_RECOVERY_PLAN.md) · [INCIDENT_RESPONSE_PLAYBOOK.md](docs/security/INCIDENT_RESPONSE_PLAYBOOK.md) · [SECURITY_DEFENSE_ARCHITECTURE.md](docs/security/SECURITY_DEFENSE_ARCHITECTURE.md) · [FINAL_SECURITY_ASSESSMENT.md](docs/security/FINAL_SECURITY_ASSESSMENT.md) |
| **Wave 4 — Reusable Security Skill** | `Wave4PortabilityVerificationTest` (`W4-PORT-01..W4-PORT-04`): Cross-stack (Java + Node/React + No-DB/No-Auth) & Cross-OS (PowerShell + Bash) portability | `4` | [PORTABILITY_VALIDATION_REPORT.md](docs/security/PORTABILITY_VALIDATION_REPORT.md) · [skills/security-engineering/SKILL.md](skills/security-engineering/SKILL.md) |
| **E2E & Context** | `AuthIntegrationTest` (`2`) + `DemoApplicationTests` (`1`): Full Auth Lifecycle, OpenAPI 3 & Spring Context wiring | `3` | [SECURITY_TEST_RESULTS.md](docs/security/SECURITY_TEST_RESULTS.md) |
| **TỔNG CỘNG** | **7 bộ kiểm thử tự động — 100% Pass Gate** | **`61`** | [FINAL_SECURITY_ASSESSMENT.md](docs/security/FINAL_SECURITY_ASSESSMENT.md) |

---

## Reusable Security Engineering Framework (`skills/security-engineering` v2.0.0)

Repository đóng gói sẵn một **framework kỹ thuật bảo mật tái sử dụng đa ngôn ngữ (zero repo coupling)** tại [`skills/security-engineering/`](skills/security-engineering/README.md) để áp dụng ngay cho bất kỳ dự án Java, Node.js, React, SQL hoặc Docker nào khác:

- **Quy trình chuẩn hóa 12 bước:** `Project ID -> Repo Analysis -> Stack Detection -> Config/Deps -> Threat Model -> Vuln Detection -> Remediation -> Hardening -> Automated Security Tests -> 5-State CI/CD Gate -> Post-Fix Verify -> Standardized Report`.
- **6 Stack Adapters nạp theo ngữ cảnh (Lazy-Load):** `java-spring-boot`, `nodejs-express-nestjs`, `react`, `sqlserver-postgresql`, `docker`, `github-actions` (tự động đánh dấu `NOT CONFIGURED` với các tầng không tồn tại).
- **10 Script chạy chéo hệ điều hành (`.ps1` cho Windows PowerShell 5.1+ & `.sh` LF cho Linux/macOS/Git Bash):**

```powershell
# Windows PowerShell — Phát hiện stack, quét secret & kiểm tra cấu hình tĩnh
.\skills\security-engineering\scripts\detect-stack.ps1 -TargetPath .
.\skills\security-engineering\scripts\secret-scan.ps1 -TargetPath .
.\skills\security-engineering\scripts\static-analysis.ps1 -TargetPath .
```

```bash
# Linux / macOS / Git Bash
bash skills/security-engineering/scripts/detect-stack.sh --target .
bash skills/security-engineering/scripts/secret-scan.sh --target .
bash skills/security-engineering/scripts/static-analysis.sh --target .
```

Xem chi tiết hướng dẫn cài đặt vào dự án khác tại [`skills/security-engineering/USAGE.md`](skills/security-engineering/USAGE.md).

---

## Cấu trúc dự án

```text
spring-security-jwt-auth/
├── README.md                                          # Tài liệu tổng quan & mục lục bảo mật
├── security.config.yml                                # Cấu hình chuẩn cho security-engineering framework
├── .security/approved-exceptions.json                 # Sổ theo dõi ngoại lệ bảo mật có kiểm soát
├── .github/workflows/
│   ├── security-gate.yml                              # CI/CD 5-state Security Gate (100% 40-char SHA pinned)
│   └── deploy-pages.yml                               # Triển khai docs/ lên GitHub Pages (100% SHA pinned)
├── docs/
│   ├── .nojekyll
│   ├── index.html                                     # Interactive Security Lab (WebCrypto + Live API Probe)
│   └── security/                                      # Toàn bộ 14 báo cáo kiểm toán, threat model, playbooks & hướng dẫn About/Pages
├── scripts/security-ops/                              # Mẫu vận hành an toàn (DB least-privilege, backup AES-256, systemd)
├── security-reports/sbom-cyclonedx.json               # CycloneDX 1.6 Software Bill of Materials (SBOM)
├── skills/security-engineering/                       # Framework bảo mật đa nền tảng v2.0.0 (6 adapters + 10 scripts)
└── Spring-Security-JWT/
    ├── pom.xml                                        # Spring Boot 3.5.16, JJWT 0.12.7, springdoc 2.10.3, Enforcer, CycloneDX
    ├── mvnw / mvnw.cmd                                # Maven Wrapper (pinned distributionSha256Sum)
    └── src/
        ├── main/java/Spring_Security_JWT/
        │   ├── auth/
        │   │   ├── config/OpenApiConfig.java          # OpenAPI 3 & bearerAuth
        │   │   ├── controllers/                       # AuthController, UserController
        │   │   ├── models/                            # Gender, RefreshToken (SHA-256 + familyId), SecurityERole, SecurityRole
        │   │   ├── OTP/util/                          # EmailUtil, OtpUtil, AccountValidationUtil, GlobalExceptionHandler
        │   │   ├── payload/                           # Request DTOs (@Size bounds) & Response DTOs (TokenStore, UserDto)
        │   │   ├── repository/                        # RefreshTokenRepository, RoleRepository
        │   │   └── security/                          # WebSecurityConfig, ProductionSecurityValidator, RateLimitFilter/Service, SecurityAuditService, JwtUtils
        │   └── modules/                               # account, accountRole, verification (BOPLA-protected APIs)
        ├── main/resources/
        │   ├── application.properties                 # Zero-Setup H2 & biến môi trường mặc định
        │   ├── application-dev.properties             # Dev profile (otp-expose-in-dev=true)
        │   ├── application-prod.properties            # Fail-closed production defaults
        │   └── static/index.html                      # Local API Test Studio UI (CSPRNG samples, safe DOM)
        └── test/java/Spring_Security_JWT/             # 7 JUnit 5 suites = 61 Automated Tests
            ├── SecurityPenetrationTest.java           # 36 PT-01..PT-36
            ├── Wave1AppSecVerificationTest.java       # 11 W1-*
            ├── Wave2SupplyChainVerificationTest.java  #  4 W2-*
            ├── Wave3ResilienceVerificationTest.java   #  3 W3-*
            ├── Wave4PortabilityVerificationTest.java  #  4 W4-*
            ├── AuthIntegrationTest.java               #  2 E2E
            └── demo/DemoApplicationTests.java         #  1 Context
```
