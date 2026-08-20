# BÁO CÁO PHÂN TÍCH LỖI VÀ MÃ NGUỒN TỐI ƯU (REFACTORED)

---

## PHẦN 1: PHÂN TÍCH CÁC LỖ HỔNG BẢO MẬT VÀ LỖI LOGIC

### 1. Lỗ hổng Hardcode API Keys (Nghiêm trọng - Security Risk)
- **Vấn đề**: Các thông số nhạy cảm như `publicKey` ("pk-lf-1234567890abcdef") và `secretKey` ("sk-lf-0987654321fedcba") bị đưa trực tiếp vào mã nguồn Java.
- **Tác hại**: 
  - Khi mã nguồn được commit lên hệ thống quản lý phiên bản (Git/GitHub/GitLab), bất kỳ ai có quyền truy cập repo đều lấy được API Key.
  - Kẻ xấu có thể lợi dụng Key này để truy vấn toàn bộ telemetry/trace dữ liệu của doanh nghiệp hoặc làm giả dữ liệu telemetry gửi lên Langfuse.
- **Giải pháp**: Đưa cấu hình ra file `application.yml` và sử dụng biến môi trường (Environment Variables).

### 2. Lộ thông tin định danh cá nhân / Dữ liệu nhạy cảm - PII Leakage (Nghiêm trọng - Privacy Violation)
- **Vấn đề**: Đoạn code cũ ghi trực tiếp thông tin tài khoản, tên user và số tiền giao dịch công khai dạng Plain-text vào `input` và `output` của trace:
  - `input("User " + user + " chuyển tiền cho " + toAccount + " số tiền " + amount)`
  - `trace.output("Thành công chuyển khoản " + amount + " từ " + user + " sang " + toAccount)`
- **Tác hại**: Vi phạm tiêu chuẩn bảo mật ngân hàng (PCI-DSS, GDPR,...). Nhân viên giám sát Langfuse có thể nhìn thấy chi tiết giao dịch tài chính cá nhân của khách hàng.
- **Giải pháp**: Thực hiện PII Masking (ẩn/mã hóa tên người dùng, số tài khoản, số tiền) trước khi đẩy lên SDK Tracing.

### 3. Thiếu định danh Session và User ID tập trung (Lỗi Logic Tracing)
- **Vấn đề**: Trace tạo ra bằng `langfuseClient.trace(...)` nhưng không gắn `userId` và `sessionId` vào metadata/property của Trace.
- **Tác hại**: Khi hệ thống có hàng triệu giao dịch, việc truy tìm vết (Trace) theo một User cụ thể hoặc theo một Phiên làm việc (Session) trên Dashboard Langfuse là vô cùng khó khăn và không hiệu quả.
- **Giải pháp**: Thiết lập thuộc tính `.userId(...)` và `.sessionId(...)` trực tiếp trên đối tượng `Trace`.

---

## PHẦN 2: MÃ NGUỒN REFACTOR (TỐI ƯU HÓA)

### 1. Tệp cấu hình `application.yml`
```yaml
langfuse:
  public-key: ${LANGFUSE_PUBLIC_KEY:pk-lf-1234567890abcdef}
  secret-key: ${LANGFUSE_SECRET_KEY:sk-lf-0987654321fedcba}
  host: ${LANGFUSE_HOST:https://cloud.langfuse.com}
```

---

### 2. Class bind cấu hình `LangfuseProperties.java`
```java
package com.rikkeipay.config;

import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.context.annotation.Configuration;

@Configuration
@ConfigurationProperties(prefix = "langfuse")
public class LangfuseProperties {

    private String publicKey;
    private String secretKey;
    private String host;

    public String getPublicKey() {
        return publicKey;
    }

    public void setPublicKey(String publicKey) {
        this.publicKey = publicKey;
    }

    public String getSecretKey() {
        return secretKey;
    }

    public void setSecretKey(String secretKey) {
        this.secretKey = secretKey;
    }

    public String getHost() {
        return host;
    }

    public void setHost(String host) {
        this.host = host;
    }
}
```

---

### 3. Class cấu hình Bean `LangfuseConfig.java`
```java
package com.rikkeipay.config;

import io.langfuse.client.LangfuseClient;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class LangfuseConfig {

    private final LangfuseProperties langfuseProperties;

    // Inject properties thông qua Constructor Injection
    public LangfuseConfig(LangfuseProperties langfuseProperties) {
        this.langfuseProperties = langfuseProperties;
    }

    @Bean
    public LangfuseClient langfuseClient() {
        return new LangfuseClient(
            langfuseProperties.getPublicKey(),
            langfuseProperties.getSecretKey(),
            langfuseProperties.getHost()
        );
    }
}
```

---

### 4. Class nghiệp vụ `TransferService.java`
```java
package com.rikkeipay.service;

import io.langfuse.client.LangfuseClient;
import io.langfuse.client.model.Trace;
import org.springframework.stereotype.Service;

@Service
public class TransferService {

    private final LangfuseClient langfuseClient;

    // Sử dụng Constructor Injection thay cho @Autowired field
    public TransferService(LangfuseClient langfuseClient) {
        this.langfuseClient = langfuseClient;
    }

    public void processTransfer(String userId, String sessionId, String toAccount, double amount) {
        // 1. Thực hiện Masking dữ liệu nhạy cảm (PII)
        String maskedUser = maskData(userId);
        String maskedToAccount = maskData(toAccount);

        // 2. Tạo Trace có đầy đủ userId, sessionId và input đã được ẩn thông tin nhạy cảm
        Trace trace = langfuseClient.trace(new Trace()
            .name("bank-transfer")
            .userId(userId)
            .sessionId(sessionId)
            .input(String.format("User %s thực hiện chuyển tiền đến tài khoản %s", maskedUser, maskedToAccount))
        );

        System.out.println("Processing transfer...");

        // 3. Ghi output đã ẩn dữ liệu PII
        trace.output(String.format("Thành công chuyển khoản tới tài khoản %s", maskedToAccount));
    }

    /**
     * Hàm hỗ trợ che mờ thông tin nhạy cảm (PII Masking)
     * Ví dụ: "123456789" -> "12******9"
     */
    private String maskData(String input) {
        if (input == null || input.isEmpty()) {
            return "***";
        }
        if (input.length() <= 4) {
            return "****";
        }
        int visibleLength = 2;
        String prefix = input.substring(0, visibleLength);
        String suffix = input.substring(input.length() - visibleLength);
        return prefix + "****" + suffix;
    }
}
```