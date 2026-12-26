# 🔐 Spring Security JWT Authentication

## 📌 Giới thiệu
Dự án triển khai **Spring Boot 3**, **Spring Security** và **JWT (JSON Web Token)** theo cơ chế **stateless**, đóng gói gọn nhẹ (`jar`), hỗ trợ tái sử dụng trực tiếp cho nhiều dự án thông qua biến môi trường mà không cần sửa code.

## 🚀 Tính năng
- 📄 Đăng ký tài khoản tối giản (`id`, `email`, `password`; `phone` và `fullname` không bắt buộc) & xác thực OTP qua email (hoặc log/dev mode khi chưa cấu hình SMTP).
- 🔑 Sinh **Access Token (JWT)** & **Refresh Token** (`POST /api/auth/refreshtoken`) kèm thu hồi token khi đăng xuất (`POST /api/auth/logout`).
- 🛡️ Phân quyền theo vai trò (`ADMIN`, `USER`, `MANAGER`, `SUPPLIER`, `STAFF` tự động seed khi khởi động) và bảo vệ route qua `@PreAuthorize`.
- 🔄 Đổi mật khẩu (`PUT /api/auth/change-password`), quên mật khẩu & đặt lại mật khẩu bằng OTP (`PUT /api/auth/forgot-password`, `PUT /api/auth/reset-password`).
- 🌐 Cấu hình CORS, public paths, JWT, database, SMTP qua biến môi trường.
- 🧪 Tích hợp **Swagger UI / OpenAPI 3** để kiểm thử API trực tiếp trên trình duyệt.

## ⚡ Chạy nhanh (Zero-Setup Dev Mode)
Mặc định ứng dụng dùng H2 in-memory và không yêu cầu SQL Server hay SMTP để khởi động:

```bash
cd Spring-Security-JWT
mvn spring-boot:run -Dspring-boot.run.profiles=dev
```

- Với profile `dev` (`application-dev.properties`), nếu `MAIL_HOST` để trống, mã OTP sẽ được log ở mức `INFO` và trả về trong trường `otp` của JSON response để tiện test.
- Kiểm thử API trực quan trên trình duyệt tại:
  - **API Test Studio UI**: `http://localhost:8081/` (tự động đọc OpenAPI, hiển thị response thực tế, giải mã JWT, lịch sử request và sinh câu lệnh `curl` tương ứng)
  - **Swagger UI**: `http://localhost:8081/swagger-ui/index.html` (nhấn **Authorize** và nhập JWT để gọi các endpoint bảo vệ)
  - **OpenAPI JSON**: `http://localhost:8081/v3/api-docs`

## ⚙️ Cấu hình tái sử dụng qua biến môi trường
Tất cả cấu hình nằm trong `Spring-Security-JWT/src/main/resources/application.properties` và có thể ghi đè trực tiếp bằng biến môi trường:

| Biến môi trường | Mặc định | Mô tả |
|---|---|---|
| `SERVER_PORT` | `8081` | Cổng HTTP của ứng dụng |
| `APP_NAME` | `Auth Service` | Tên dịch vụ (hiển thị trên Swagger UI & tiêu đề email) |
| `DB_URL` | `jdbc:h2:mem:authdb;DB_CLOSE_DELAY=-1` | JDBC URL (hỗ trợ sẵn H2 và SQL Server `mssql-jdbc`) |
| `DB_USERNAME` | `sa` | Tên đăng nhập database |
| `DB_PASSWORD` | *(rỗng)* | Mật khẩu database |
| `JPA_DDL_AUTO` | `update` | Chế độ Hibernate DDL (`update`, `validate`, `none`, ...) |
| `JWT_SECRET` | *(rỗng — tự sinh key tạm)* | Chuỗi bí mật HS256 (tối thiểu 32 byte Base64 hoặc UTF-8 cho production) |
| `JWT_EXPIRATION_MS` | `900000` | Thời hạn Access Token (ms, mặc định 15 phút) |
| `JWT_REFRESH_EXPIRATION_MS` | `604800000` | Thời hạn Refresh Token (ms, mặc định 7 ngày) |
| `CORS_ALLOWED_ORIGINS` | `http://localhost:3000,http://localhost:8081` | Danh sách origin được phép CORS (phân tách dấu phẩy) |
| `APP_PUBLIC_PATHS` | `/api/auth/signin,.../swagger-ui.html` | Các đường dẫn không yêu cầu JWT |
| `AUTH_REQUIRE_VERIFICATION` | `true` | Bật/tắt yêu cầu xác thực OTP khi đăng ký |
| `AUTH_OTP_EXPIRATION_MINUTES` | `10` | Thời hạn mã OTP (phút) |
| `AUTH_DEFAULT_ROLE` | `USER` | Vai trò mặc định khi đăng ký |
| `AUTH_OTP_EXPOSE_IN_DEV` | `false` (`true` ở profile `dev`) | Trả `otp` trong JSON response khi SMTP chưa cấu hình |
| `MAIL_HOST`, `MAIL_PORT` | *(rỗng)*, `587` | Máy chủ SMTP; bỏ trống `MAIL_HOST` để bỏ qua gửi mail |
| `MAIL_USERNAME`, `MAIL_PASSWORD` | *(rỗng)* | Tài khoản SMTP |
| `SWAGGER_ENABLED` | `true` | Bật/tắt Swagger UI và `/v3/api-docs` |

## 🔌 Danh sách API chính
- **Public**: `POST /api/auth/signup` (`id`, `email`, `password`; `phone`/`fullname` tùy chọn), `POST /api/auth/verify-account`, `PUT /api/auth/regenerate-otp`, `POST /api/auth/signin`, `POST /api/auth/refreshtoken`, `PUT /api/auth/forgot-password`, `PUT /api/auth/reset-password` (`email`, `code`, `newPassword`)
- **Đã đăng nhập (`Bearer <JWT>`)**: `GET /users/me`, `PUT /api/auth/change-password`, `POST /api/auth/logout`
- **Quản trị (`ROLE_ADMIN`)**: `GET /api/auth/getAll`, `GET /api/auth/{email}`, `GET /api/accounts/get/all`, `GET /api/accountRole/get/all`, `GET /api/verifications/get/all`

## 🧪 Chạy kiểm thử
```bash
cd Spring-Security-JWT
mvn test
```
