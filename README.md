# Spring Security JWT Authentication

<p align="left">
  <img src="https://img.shields.io/badge/Java-17-ED8B00?style=flat-square&logo=openjdk&logoColor=white" alt="Java 17" />
  <img src="https://img.shields.io/badge/Spring%20Boot-3.2.11-6DB33F?style=flat-square&logo=springboot&logoColor=white" alt="Spring Boot 3.2.11" />
  <img src="https://img.shields.io/badge/Spring%20Security-Stateless%20JWT-6DB33F?style=flat-square&logo=springsecurity&logoColor=white" alt="Spring Security" />
  <img src="https://img.shields.io/badge/JJWT-0.11.5-000000?style=flat-square&logo=jsonwebtokens&logoColor=white" alt="JJWT 0.11.5" />
  <img src="https://img.shields.io/badge/OpenAPI%203-springdoc%202.5.0-85EA2D?style=flat-square&logo=swagger&logoColor=black" alt="OpenAPI 3" />
  <img src="https://img.shields.io/badge/Database-H2%20%7C%20SQL%20Server-0078D4?style=flat-square" alt="H2 and SQL Server" />
</p>

Dịch vụ xác thực & phân quyền tái sử dụng xây dựng trên **Spring Boot 3.2.11**, **Spring Security** và **JWT (JSON Web Token)** theo kiến trúc **stateless**, đóng gói dạng `jar`. Toàn bộ cấu hình (cổng, database, JWT, SMTP, CORS, public paths) đều được truyền qua biến môi trường để tích hợp nhanh vào các dự án khác mà không cần sửa code.

- **Repository:** [nhdinhdev03/spring-security-jwt-auth](https://github.com/nhdinhdev03/spring-security-jwt-auth)

---

## Tính năng chính

- **Đăng ký & xác thực OTP 6 chữ số:** `POST /api/auth/signup` tạo tài khoản (`id`, `email`, `password`; `phone`, `fullname`, `gender`, `role` tùy chọn), sinh mã OTP bằng `SecureRandom` (`OtpUtil`) và gửi email HTML qua SMTP hoặc log `INFO` khi chưa cấu hình `MAIL_HOST`.
- **Xác thực Stateless JWT (HS256) & Refresh Token:** Sinh **Access Token** (`15 phút` mặc định) và **Refresh Token** (`UUID` lưu bảng `refreshtoken`, `7 ngày` mặc định). Hỗ trợ gia hạn qua `POST /api/auth/refreshtoken` và thu hồi token khi đăng xuất (`POST /api/auth/logout`).
- **Phân quyền RBAC 5 vai trò tự động seed:** `ApplicationRunner` trong `WebSecurityConfig` tự động khởi tạo `ADMIN`, `USER`, `MANAGER`, `SUPPLIER`, `STAFF` (`SecurityERole`) khi ứng dụng chạy. Bảo vệ endpoint bằng `@EnableMethodSecurity` + `@PreAuthorize("hasRole('ADMIN')")`. Ngăn user thường tự gán vai trò cao hơn `AUTH_DEFAULT_ROLE` khi đăng ký.
- **Quản lý mật khẩu đầy đủ:** Đổi mật khẩu khi đã đăng nhập (`PUT /api/auth/change-password`), gửi OTP quên mật khẩu với phản hồi trung tính chống dò tài khoản (`PUT /api/auth/forgot-password`), và đặt lại mật khẩu bằng OTP (`PUT /api/auth/reset-password`).
- **Chuẩn hóa lỗi REST:** `GlobalExceptionHandler` (`@RestControllerAdvice`) ánh xạ validation, sai thông tin đăng nhập (`401`), bị khóa / từ chối truy cập / refresh token lỗi (`403`), chưa xác minh (`400`) và `ResponseStatusException` về định dạng JSON `MessageResponse`.
- **Zero-Setup Dev Mode:** Mặc định dùng **H2 in-memory** (`jdbc:h2:mem:authdb;DB_CLOSE_DELAY=-1`), hỗ trợ sẵn driver **SQL Server** (`mssql-jdbc`) khi chuyển sang production.
- **Công cụ kiểm thử API tích hợp sẵn:**
  - **API Test Studio UI** (`/` — `static/index.html`)
  - **Swagger UI** (`/swagger-ui/index.html`) & **OpenAPI JSON** (`/v3/api-docs`)

---

## Luồng xác thực (Sequence Diagram)

```mermaid
sequenceDiagram
    actor Client
    participant API as AuthController / UserController
    participant Filter as AuthTokenFilter & TokenStore
    participant DB as H2 / SQL Server
    participant Mail as EmailUtil (SMTP / Dev Log)

    Client->>API: POST /api/auth/signup (id, email, password)
    API->>DB: Save Account (verified=false) & Verification OTP
    API->>Mail: Send 6-digit OTP (or log INFO / return otp in dev)
    API-->>Client: 200 MessageResponse

    Client->>API: POST /api/auth/verify-account (id/email, otp)
    API->>DB: Validate OTP expiry & mark verified=true
    API-->>Client: 200 Account verified

    Client->>API: POST /api/auth/signin (id/email/phone, password)
    API->>DB: Verify BCrypt password, status & verified flag
    API->>DB: Create/Update RefreshToken (UUID)
    API->>Filter: Store Access JWT in TokenStore
    API-->>Client: 200 JwtResponseDTO (token, refreshToken, roles)

    Client->>Filter: GET /users/me (Authorization: Bearer JWT)
    Filter->>Filter: Validate signature & check !isTokenRevoked(jwt)
    Filter->>API: Authenticated UserDetailsImpl
    API-->>Client: 200 UserDto

    Client->>API: POST /api/auth/refreshtoken (refreshToken)
    API->>DB: Lookup & verify RefreshToken expiry
    API->>Filter: Save new Access JWT in TokenStore
    API-->>Client: 200 TokenRefreshResponse (new accessToken, refreshToken)

    Client->>API: POST /api/auth/logout (Authorization: Bearer JWT)
    API->>Filter: tokenStore.revokeToken(jwt, expiry)
    API->>DB: Delete RefreshToken by accountId
    API-->>Client: 200 Logged out successfully
```

> **Lưu ý kiến trúc `TokenStore`:** Danh sách JWT đang hoạt động và JWT đã thu hồi khi logout được lưu trong bộ nhớ (`ConcurrentHashMap` trong `TokenStore.java`). Với môi trường chạy nhiều instance hoặc cần bền vững qua lần khởi động lại, hãy thay thế bằng store tập trung (ví dụ Redis).

---

## Cài đặt & Chạy nhanh (Zero-Setup Dev Mode)

### Yêu cầu
- **JDK 17**
- **Maven** (hoặc dùng Maven Wrapper `./mvnw` / `.\mvnw.cmd` có sẵn trong `Spring-Security-JWT/`)

### 1. Clone repository

```bash
git clone https://github.com/nhdinhdev03/spring-security-jwt-auth.git
cd spring-security-jwt-auth/Spring-Security-JWT
```

### 2. Chạy ở chế độ Dev (H2 in-memory, không cần SQL Server/SMTP)

```bash
# Linux / macOS
./mvnw spring-boot:run -Dspring-boot.run.profiles=dev

# Hoặc nếu đã cài Maven global
mvn spring-boot:run -Dspring-boot.run.profiles=dev
```

```powershell
# Windows PowerShell
.\mvnw.cmd spring-boot:run -Dspring-boot.run.profiles=dev
```

Khi bật profile `dev` (`application-dev.properties`), `app.auth.otp-expose-in-dev=true`: nếu `MAIL_HOST` để trống, mã OTP sẽ được ghi log ở mức `INFO` **và** trả về trong trường `otp` của JSON `MessageResponse` để kiểm thử nhanh.

### 3. Build & Kiểm thử

```bash
# Chạy unit/integration test (AuthIntegrationTest, DemoApplicationTests)
./mvnw test

# Đóng gói file JAR
./mvnw package -DskipTests
```

---

## Công cụ kiểm thử tích hợp sẵn

Sau khi khởi chạy (cổng mặc định `8081`), mở trực tiếp trên trình duyệt:

| Giao diện | URL | Chức năng |
| :--- | :--- | :--- |
| **API Test Studio UI** | `http://localhost:8081/` | Tự động đọc OpenAPI JSON, **Chạy luồng Auth mẫu** tự động qua HTTP, nút gọi nhanh `/users/me`, điền nhanh **OTP vào Verify** & **Refresh Token**, format JSON, lưu lịch sử request, **Copy `curl`** tương ứng (`src/main/resources/static/index.html`) |
| **Swagger UI** | `http://localhost:8081/swagger-ui/index.html` | Tài liệu tương tác OpenAPI 3 với security scheme `bearerAuth` (nhấn **Authorize** và dán Access JWT để gọi các endpoint bảo vệ) |
| **OpenAPI JSON** | `http://localhost:8081/v3/api-docs` | Đặc tả OpenAPI 3 dạng JSON (cấu hình trong `OpenApiConfig.java`) |

---

## Cấu hình qua biến môi trường

Tất cả cấu hình nằm trong `Spring-Security-JWT/src/main/resources/application.properties` và có thể ghi đè trực tiếp bằng biến môi trường hệ điều hành. Không commit giá trị bí mật thật vào Git.

| Biến môi trường | Mặc định | Mô tả |
| :--- | :--- | :--- |
| `SERVER_PORT` | `8081` | Cổng HTTP của ứng dụng |
| `APP_NAME` | `Auth Service` | Tên dịch vụ hiển thị trên Swagger UI & tiêu đề email OTP |
| `DB_URL` | `jdbc:h2:mem:authdb;DB_CLOSE_DELAY=-1` | JDBC URL (hỗ trợ sẵn H2 và SQL Server qua `mssql-jdbc`) |
| `DB_USERNAME` | `sa` | Tài khoản kết nối database |
| `DB_PASSWORD` | *(rỗng)* | Mật khẩu database (đặt placeholder/secret qua env ở production) |
| `JPA_DDL_AUTO` | `update` | Chế độ Hibernate DDL (`update`, `validate`, `none`, ...) |
| `JWT_SECRET` | *(rỗng — tự sinh khóa HS256 tạm)* | Khóa bí mật ký JWT HS256 (**bắt buộc ≥ 32 byte / 256-bit** dạng Base64 hoặc UTF-8 ở production; hỗ trợ fallback property `bezkoder.app.jwtSecret`) |
| `JWT_EXPIRATION_MS` | `900000` | Thời hạn Access Token (ms, mặc định `15 phút`) |
| `JWT_REFRESH_EXPIRATION_MS` | `604800000` | Thời hạn Refresh Token (ms, mặc định `7 ngày`) |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:3000,http://localhost:8081` | Danh sách origin được phép CORS (phân tách dấu phẩy) |
| `APP_PUBLIC_PATHS` | `/,/index.html,/api/auth/signin,/api/auth/signup,/api/auth/verify-account,/api/auth/regenerate-otp,/api/auth/forgot-password,/api/auth/reset-password,/api/auth/refreshtoken,/v3/api-docs/**,/swagger-ui/**,/swagger-ui.html` | Các đường dẫn không yêu cầu JWT (ngoài `/error`) |
| `AUTH_REQUIRE_VERIFICATION` | `true` | Bật/tắt bắt buộc xác thực OTP khi đăng ký & đăng nhập |
| `AUTH_OTP_EXPIRATION_MINUTES` | `10` | Thời hạn hiệu lực của mã OTP (phút) |
| `AUTH_DEFAULT_ROLE` | `USER` | Vai trò mặc định gán khi đăng ký |
| `AUTH_OTP_EXPOSE_IN_DEV` | `false` (`true` ở profile `dev`) | Trả kèm trường `otp` trong JSON response khi `MAIL_HOST` để trống |
| `MAIL_HOST` | *(rỗng)* | Máy chủ SMTP; bỏ trống để bỏ qua gửi mail và chỉ log `INFO` |
| `MAIL_PORT` | `587` | Cổng SMTP |
| `MAIL_USERNAME` | *(rỗng)* | Tài khoản email SMTP |
| `MAIL_PASSWORD` | *(rỗng)* | Mật khẩu / App Password SMTP |
| `MAIL_SMTP_AUTH` | `true` | Bật xác thực SMTP |
| `MAIL_SMTP_STARTTLS` | `true` | Bật STARTTLS khi gửi email SMTP |
| `SWAGGER_ENABLED` | `true` | Bật/tắt Swagger UI và `/v3/api-docs` |

Ví dụ cấu hình biến môi trường khi kết nối SQL Server & SMTP ở production (chỉ là placeholder):

```bash
export DB_URL="jdbc:sqlserver://<DB_HOST>:1433;databaseName=<DB_NAME>;encrypt=true;trustServerCertificate=true"
export DB_USERNAME="<DB_USERNAME>"
export DB_PASSWORD="<DB_PASSWORD>"
export JWT_SECRET="<REPLACE_WITH_BASE64_256BIT_SECRET>"
export MAIL_HOST="smtp.gmail.com"
export MAIL_PORT="587"
export MAIL_USERNAME="<SMTP_EMAIL>"
export MAIL_PASSWORD="<SMTP_APP_PASSWORD>"
export JPA_DDL_AUTO="validate"
export AUTH_OTP_EXPOSE_IN_DEV="false"
```

---

## Danh sách API Endpoints

Tất cả endpoint dưới đây được đối chiếu trực tiếp từ 5 controller (`AuthController`, `UserController`, `AccountAPI`, `AccountRoleAPI`, `VerificationsAPI`):

| Method | Đường dẫn | Quyền truy cập | Request Body / Params | Response / Ghi chú |
| :--- | :--- | :--- | :--- | :--- |
| `POST` | `/api/auth/signup` | Public | `id`, `email`, `password` (8–40 ký tự); tùy chọn: `fullname`, `phone` (10–15 ký tự), `gender`, `role` | `MessageResponse` (gán role cao hơn `AUTH_DEFAULT_ROLE` yêu cầu `ROLE_ADMIN`; kèm `otp` ở dev mode nếu không gửi mail) |
| `POST` | `/api/auth/verify-account` | Public | `id` (username hoặc email), `otp` | `MessageResponse` — kích hoạt `verified=true` và vô hiệu hóa OTP |
| `PUT` | `/api/auth/regenerate-otp` | Public | `email` | `MessageResponse` — vô hiệu hóa OTP cũ và sinh mã OTP mới |
| `POST` | `/api/auth/signin` | Public | `id` (username, SĐT hoặc email), `password` | `JwtResponseDTO` (`id`, `phone`, `fullname`, `email`, `address`, `birthday`, `gender`, `image`, `roles`, `token`, `refreshToken`, `type="Bearer"`) |
| `POST` | `/api/auth/refreshtoken` | Public | `refreshToken` | `TokenRefreshResponse` (Access JWT mới + Refresh Token hiện tại) |
| `PUT` | `/api/auth/forgot-password` | Public | `email` | `MessageResponse` trung tính chống liệt kê tài khoản (kèm `otp` ở dev mode nếu không gửi mail) |
| `PUT` | `/api/auth/reset-password` | Public | `email`, `code`, `newPassword` (8–40 ký tự) | `MessageResponse` — đặt lại mật khẩu và đánh dấu OTP đã dùng |
| `PUT` | `/api/auth/change-password` | Authenticated (`Bearer JWT`) | `oldPassword`, `newPassword` (8–40 ký tự), `confirmNewPassword` | `MessageResponse` |
| `POST` | `/api/auth/logout` | Authenticated (`Bearer JWT`) | Header `Authorization: Bearer <token>` | `MessageResponse` — thu hồi JWT trong `TokenStore` & xóa `RefreshToken` của tài khoản |
| `GET` | `/users/me` | Authenticated (`Bearer JWT`) | — | `UserDto` thông tin tài khoản hiện tại |
| `GET` | `/api/auth/getAll` | `ROLE_ADMIN` | — | `List<UserDto>` |
| `GET` | `/api/auth/{email}` | `ROLE_ADMIN` | Path variable `email` | `UserDto` hoặc `404` |
| `GET` | `/api/accounts/get/all` | `ROLE_ADMIN` | — | `List<Account>` |
| `GET` | `/api/accountRole/get/all` | `ROLE_ADMIN` | — | `List<AccountRole>` |
| `GET` | `/api/verifications/get/all` | `ROLE_ADMIN` | — | `List<Verifications>` |

---

## Cấu trúc dự án

```text
spring-security-jwt-auth/
├── README.md
└── Spring-Security-JWT/
    ├── pom.xml                                        # Spring Boot 3.2.11, Java 17, JJWT 0.11.5, springdoc 2.5.0
    ├── mvnw / mvnw.cmd                                # Maven Wrapper
    └── src/
        ├── main/
        │   ├── java/Spring_Security_JWT/
        │   │   ├── Spring_Security_JWTApplication.java
        │   │   ├── auth/
        │   │   │   ├── config/OpenApiConfig.java      # Cấu hình OpenAPI 3 & bearerAuth
        │   │   │   ├── controllers/                   # AuthController, UserController
        │   │   │   ├── models/                        # Gender, RefreshToken, SecurityERole, SecurityRole
        │   │   │   ├── OTP/util/                      # EmailUtil, OtpUtil, AccountValidationUtil, GlobalExceptionHandler, exceptions
        │   │   │   ├── payload/request/               # SignupRequest, LoginRequest, ChangePasswordRequest, ForgotPassword, NewOtp, TokenRefreshRequest
        │   │   │   ├── payload/response/              # JwtResponseDTO, MessageResponse, TokenRefreshResponse, TokenStore, UserDto
        │   │   │   ├── repository/                    # RefreshTokenRepository, RoleRepository
        │   │   │   └── security/                      # WebSecurityConfig, jwt/ (JwtUtils, AuthTokenFilter, AuthEntryPointJwt), services/
        │   │   └── modules/
        │   │       ├── account/                       # Account, AccountDAO, AccountAPI
        │   │       ├── accountRole/                   # AccountRole, AccountRolePK, AccountRoleDAO, AccountRoleAPI
        │   │       └── verification/                  # Verifications, VerificationsDAO, VerificationsAPI
        │   └── resources/
        │       ├── application.properties             # Cấu hình env vars mặc định (H2, JWT, SMTP, CORS, Swagger)
        │       ├── application-dev.properties         # Bật app.auth.otp-expose-in-dev=true
        │       └── static/index.html                  # API Test Studio UI
        └── test/java/Spring_Security_JWT/
            ├── AuthIntegrationTest.java               # Kiểm thử tích hợp luồng Auth/JWT/OTP
            └── demo/DemoApplicationTests.java
```
