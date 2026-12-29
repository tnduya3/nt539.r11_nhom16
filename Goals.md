# Project Specification: Natural Language to ACL & Firewall Assistant

> **Audience:** AI Coding Agent & Project Developers  
> **Project:** Trợ lý ACL và Firewall từ Ngôn ngữ Tự nhiên (`nt539-a3`)

---

## 1. Problem Statement & Core Objectives

Hệ thống giải quyết hai bài toán cốt lõi trong quản trị mạng bằng cách kết hợp **LLM** với **cơ chế kiểm chứng thực thi và phân tích tất định**:

1. **NL-to-Firewall Translation with Verification-in-the-Loop:**
   - Dịch chính sách bảo mật từ ngôn ngữ tự nhiên (kèm ngữ cảnh mạng và tập luật hiện có nếu có) thành rule `iptables` (hoặc `nftables` / ACL).
   - Tự động kiểm tra cú pháp, nạp rule vào môi trường Linux Network Namespace cô lập (`ns_client` → `ns_fw` → `ns_server`), chạy các gói thử và phản hồi lỗi để LLM tự sửa (tối đa $K = 3$ vòng lặp).
2. **Rule Anomaly Detection (Shadowing & Redundancy):**
   - Phát hiện và giải thích các luật bị **che khuất/xung đột (shadowing)** và **dư thừa (redundancy)** theo ngữ nghĩa khớp tuần tự (first-match).
   - Phải kết hợp bộ phân tích tất định (Deterministic Analyzer kiểm tra bao phủ CIDR/port/protocol/action/order) để tránh ảo giác của LLM.

---

## 2. Input & Output Specification

### Inputs
- **Natural Language Policy:** Mô tả yêu cầu lọc gói (tiếng Việt hoặc tiếng Anh), có thể chứa ngoại lệ, dải CIDR, khoảng port, hoặc nhiều điều kiện kết hợp.
- **Network Context (Optional):** Ánh xạ tên vùng mạng/thiết bị sang IP/CIDR/port.
- **Existing Ruleset (Optional):** Tập luật đang tồn tại trên firewall (`existing_rules`), là đầu vào khách quan dùng để chèn luật mới và dò xung đột.
- **Target Format:** `iptables` (chain `FORWARD` trong phạm vi prototype hiện tại).

### Outputs
- **Generated Rules:** Danh sách rule hợp lệ cú pháp.
- **Verification Report:** Trạng thái `PASS`/`FAIL` cho từng gói thử (expected vs. actual).
- **Anomaly Report:** Danh sách các cặp luật bất thường theo định dạng chuẩn:
  - `type`: `SHADOWING` | `REDUNDANCY`
  - `blocking_rule_id`: chỉ số/rule đứng trước
  - `affected_rule_id`: chỉ số/rule đứng sau
  - `explanation`: giải thích ngắn gọn bằng ngôn ngữ tự nhiên

---

## 3. Verification Sandbox Architecture

Môi trường mô phỏng bắt buộc cô lập hoàn toàn khỏi máy host:
- **3 Linux Network Namespaces (`ip netns`):**
  - `ns_client` (`10.0.1.0/24`): phát gói thử bằng Scapy.
  - `ns_fw` (Router/Firewall): bật `ip_forward`, nơi nạp và flush rule `iptables`.
  - `ns_server` (`10.0.2.0/24`): nhận và xác nhận gói đi qua.
- **Test Isolation:** Flush toàn bộ rule (`iptables -F` / đặt lại trạng thái sạch) trước mỗi kịch bản để đảm bảo không rò rỉ trạng thái giữa các lần test.

---

## 4. Baselines & Mandatory Evaluation Metrics

### Baselines
1. **Baseline 1 (Mandatory — One-shot LLM):** Gọi cùng một model LLM đúng 1 lần, không có vòng lặp kiểm thử và tự sửa.
2. **Baseline 2 (Recommended — Template/Rule-based):** Trích xuất thực thể bằng regex/từ khóa và điền mẫu rule cố định (để làm rõ lợi thế của LLM với câu lệnh đa dạng/ngoại lệ).

### Mandatory Metrics
1. **Translation / Verification Metrics:**
   - **Syntax Validity Rate:** Tỉ lệ tập luật hợp lệ cú pháp.
   - **Packet Test Accuracy:** $\frac{\text{Số gói xử lý đúng (ALLOW/DENY)}}{\text{Tổng số gói thử}}$.
   - **Policy-level Exact Pass Rate:** Tỉ lệ chính sách vượt qua 100% gói thử của chính sách đó.
2. **Anomaly Detection Metrics:**
   - **Precision**, **Recall**, và **F1-Score** cho cả `SHADOWING` và `REDUNDANCY`.
   - Phải đánh giá ở **mức cặp rule (pair-level)**: `(blocking_rule, affected_rule, type)`.
3. **Operational Metrics:**
   - **Avg. Refinement Iterations:** Số vòng lặp trung bình của Agent.
   - **Latency / API Calls** (bổ trợ).

---

## 5. Dataset Quality Standards

Một bộ dữ liệu đạt chuẩn cho đề tài này cần:
- Bao phủ 3 mức độ: **Single-rule (Dễ)**, **Multi-condition & Exceptions (Trung bình)**, **Multi-rule Updates & Anomalies (Khó)**.
- Có đủ gói thử biên (**edge cases**): IP đầu/cuối dải CIDR, port biên, giao thức khác, chiều lưu lượng ngược, và ca ngoại lệ đa tầng.
- Tách bạch rõ `existing_rules` cố định trong dữ liệu (không để LLM tự phân biệt rule mới/cũ).