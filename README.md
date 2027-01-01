# Lab 10 — Secure Group Multicast & ABAC Policy Simulator

## Thông tin bài nộp

- Sinh viên: **Lê Hồng Thái**
- Mã sinh viên: **N23DCCN054**
- Email trường: **n23dccn054@student.ptithcm.edu.vn**
- Đơn vị: Khoa Công nghệ Thông tin 2, Học viện Công nghệ Bưu chính Viễn thông – Phân viện TP. Hồ Chí Minh
- Môn học: **INT1405 – Hệ thống Phân tán**

Đề: **lect10_security_mechanisms.pdf, slide 36–40** trong [thư mục Lecture Notes](https://drive.google.com/drive/folders/1TkPHl5EAJhhNn8sjPPWJI7ZluzF8GQKG). [Mở Lecture 10](https://drive.google.com/file/d/1TdY4MLseLhfyEF3GF2jTGjKMk4YkqgZ7/view).

Python + Flask, frontend HTML/CSS/JavaScript; `cryptography` thực hiện AES-256-GCM. Không cần hệ quản trị cơ sở dữ liệu. Khóa, lịch sử và tin nhắn nằm trong RAM. Cấu trúc độc lập giống Lab 3–9, không import từ các folder lab khác.

## Cài đặt và chạy

Từ thư mục chứa file chạy, dùng Python 3.10 trở lên. Trên Windows dùng `py -m venv .venv` và thay `.venv/bin/python` bằng `.venv\Scripts\python.exe`.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python app.py
```

Mở **http://127.0.0.1:5110**. Dừng web và các process con bằng Ctrl+C. Dashboard bind localhost.

Giao diện nền tối, ba cột trong một màn hình laptop. Nội dung dài cuộn trong từng khung; màn hình hẹp có tab Điều khiển / Cây & kết quả / Chi tiết & log. Bấm một khóa hay client trên cây, hoặc dùng danh sách chọn bên phải, để xem trạng thái thật. Nút Tải trace JSON xuất lịch sử và metadata, không xuất khóa bí mật.

## Thử ba tình huống mẫu

Các kịch bản mẫu Reset và khởi động lại nhóm để dễ đối chiếu.

1. **Join · Không đọc được tin cũ**
   - C1…C7 đang trong nhóm; C8 chưa có khóa. C1 gửi tin với root epoch 1.
   - C8 Join, controller đổi các khóa K7, K3, K_root và cấp khóa lá mới K15 cho C8.
   - Các thành viên cũ nhận 3 encrypted rekey blocks; C8 nhận thêm một bootstrap bundle được mã hóa bằng khóa lá riêng.
   - C8 thử giải mã ciphertext cũ bằng khóa mới: **AES-GCM từ chối**. Cả 8 client giải mã được tin gửi sau Join.
2. **Leave · Không đọc được tin mới**
   - Nhóm đủ 8 người, sau đó C7 rời nhóm. K7, K3, K_root được đổi từ dưới lên.
   - C7 cố tình giữ khóa cũ và vẫn được nhận ciphertext để kiểm chứng thực tế. C7 không có khóa mới, nên AES-GCM từ chối tin mới; các thành viên còn lại giải mã thành công.
   - C7 vẫn có thể đọc tin cũ nếu còn khóa tương ứng; mục tiêu của Leave là ngăn đọc tin **sau khi rời**, không xóa ký ức đã biết.
3. **ABAC · Kiểm tra quyền và giờ**
   - C2 (Subscriber), Action PUBLISH, 10:00 → DENY.
   - C1 (Publisher), PUBLISH, 19:00 → DENY.
   - C1, Action READ, 10:00 → DENY.
   - C1, PUBLISH, 10:00 → ALLOW; lúc này mới mã hóa và phát tin.

Policy trong bài: **Role == Publisher AND Action == PUBLISH AND 08:00 <= Time <= 18:00**. Role được gán khi enrollment (C1 Publisher, C2…C8 Subscriber), không lấy từ trường role do người gửi tự khai. Giờ trên web là **đồng hồ mô phỏng** để thử điều kiện thời gian, không phải giờ hệ thống hay nguồn thời gian tin cậy của hệ thống production.

## Tự thao tác

- **Khởi động nhóm:** tạo 9 process TCP (1 Key Server + 8 client). C1–C7 có khóa; C8 ngoài nhóm. Bấm lại không đổi khóa.
- Chọn **C8 → Join**; chọn một member đang trong nhóm → **Leave**. Bấm Join/Leave sai trạng thái sẽ báo lỗi.
- Chọn **C1**, giờ **10:00**, Action **PUBLISH**, nhập nội dung → **Multicast**.
- Chọn C2 để thử sai Role, hoặc C1 và giờ 19:00 để thử ngoài giờ.
- **Thử giải mã tin cũ:** dùng root key hiện tại của client để giải mã ciphertext đầu tiên còn lưu ở controller. Một client đã đổi khóa có thể không đọc được tin cũ bằng khóa hiện tại — dashboard cố tình không giữ cả kho khóa lịch sử.
- **Sửa ciphertext:** lật một bit gói mới nhất và gửi tới client đã chọn; GCM từ chối nếu tag không xác thực.
- **Reset:** dừng process và xóa trạng thái phiên. Khóa mới chỉ sinh lại khi khởi động nhóm.

Chọn C1…C8 ở cột phải để xem leaf key + path KEKs + root fingerprint, số gói bị từ chối và tin đã nhận. Chọn Key Server để xem cây, block đổi khóa (ciphertext), ABAC và gói tin mới nhất. Fingerprint chỉ là SHA-256 rút gọn để đối chiếu, không phải khóa thật.

## Báo cáo thiết kế

### 1. Kiến trúc và ranh giới process

```text
Trình duyệt (HTML / CSS / JavaScript)
          │ HTTP: /api/state, /api/action
          ▼
Flask dashboard / process supervisor
          │ lệnh điều khiển qua TCP
          ├── Key Server process: cây LKH, membership, ABAC, mã hóa
          ├── C1 process: Publisher, giữ khóa riêng trên nhánh
          ├── C2 … C7 process: Subscriber, giữ khóa riêng trên nhánh
          └── C8 process: ngoài nhóm ban đầu, Join khi yêu cầu

Client Join/Leave/Publish → TCP tới Key Server
Key Server → TCP REKEY / ciphertext tới các client
```

Mỗi actor có TCP listener, RAM và nhật ký riêng, được tạo bằng `multiprocessing` spawn. Port nội bộ cấp động; web dùng 5110. Dashboard không giả lập giải mã bằng JavaScript: trạng thái được truy vấn qua TCP từ process. Fan-out gửi **cùng một ciphertext** qua TCP tới các client; đây là multicast logic trên TCP, không phải IP multicast/UDP.

`GroupWorker` chạy vai trò server/client tùy actor. Client PUBLISH/Join/Leave không giữ khóa thread-local trong lúc gọi server, để server có thể gọi lại client khi đổi khóa/phát tin. Key Server tuần tự hóa membership changes và publish bằng RLock. Không có process nào đọc biến khóa của process khác bằng shared memory.

### 2. Cây LKH

Cây nhị phân cố định capacity 8, height 3, đánh số heap:

```text
                  K_root (node 1)
               /                 \
             K2                  K3
           /    \              /    \
          K4    K5            K6     K7
         / \   / \          / \    / \
        C1 C2 C3 C4         C5 C6  C7 C8
   leaf 8  9 10 11         12 13  14 15
```

Mỗi client trong nhóm giữ đúng 4 khóa = leaf + 2 KEK + root. Cây vẫn có 8 vị trí khi chỉ 7 thành viên đang tham gia. Đây là capacity cố định của demo, không hỗ trợ thành viên thứ 9 hoặc tự cân bằng cây.

**Join:** cấp khóa lá mới cho người Join; sinh lại các ancestor. Người cũ nhận ancestor mới mã hóa dưới ancestor cũ mà họ đã giữ. Người mới nhận cả nhánh mới trong một bundle mã hóa bằng leaf key vừa provision. Không gửi khóa cũ cho người mới. Rejoin cũng đổi leaf key để không tái sử dụng khóa cá nhân của lần tham gia trước.

**Leave:** loại member khỏi membership, đổi ancestor. Mỗi ancestor mới được mã hóa dưới các khóa con còn có người sống; các bước dưới xử lý trước để client dùng khóa con mới mở khóa cha mới. Không bọc khóa mới bằng ancestor cũ đã lộ cho người rời nhóm. Leaf của người rời không dùng để bọc block.

### 3. Đếm rekey blocks đúng với trace

Đề slide 39 cho ví dụ Join 3 blocks và Leave 6 blocks với h=3. Bản này ghi **số block mã hóa thực tế**, phân biệt với số lần gửi TCP:

- Join C8: **3 group rekey blocks + 1 bootstrap bundle** riêng cho người mới.
- Leave một người từ cây đủ 8: **5 blocks = 1 + 2 + 2**. Ở parent sát lá chỉ có một child còn người nhận, nên bỏ block gửi cho nhánh đã bị thu hồi. Số này nằm trong giới hạn minh họa **2h = 6** của slide và vẫn là **O(log N)**. Không tạo block thừa hoặc đếm giả thành 6.
- [RFC 2627, Table 1](https://www.rfc-editor.org/rfc/rfc2627.html) cũng liệt kê 5 transmission/key blocks cho N=8, degree 2 khi một khóa trên mỗi thông điệp.
- Nhóm thưa có thể dùng ít block hơn. Chi phí đếm **encrypted key blocks** là logarithmic; TCP fan-out minh họa vẫn cần gửi tới O(N) listener. Không tuyên bố số socket transmission là O(log N).

Client báo ACK gồm các node key đã cập nhật và root epoch. Nếu một client không nhận được rekey vì offline, nó giữ khóa cũ hoặc không có khóa; lần giải mã tiếp theo thất bại. Bản này chưa có giao thức retry/catch-up cho mất bản tin; Leave rồi Join lại hoặc Reset để enrollment lại.

### 4. Mã hóa và xác thực

`AESGCM.generate_key(bit_length=256)` sinh các key; mỗi gói dùng nonce ngẫu nhiên 12 byte. GCM trả ciphertext kèm tag 128 bit. Header (type, epoch/message ID, key ID, wrapping key epoch) được đưa vào AAD, nên sửa header hoặc ciphertext cũng làm tag verification thất bại. `InvalidTag` được hiển thị thành GCM_REJECT.

Gói REKEY có header chỉ ra node cần đổi và khóa con/khóa cũ dùng để mở, phần bí mật là map `{Node_ID: {epoch, key}}` nằm trong ciphertext. Client thử các block có wrapping key đúng epoch, chỉ lưu những key trên nhánh của chính mình. Epoch giúp tránh nhầm node ID khi đã đổi khóa.

AES-GCM kiểm tra bằng khóa client thật đang giữ, **không dùng cờ member_active để giả từ chối**. Vì vậy client rời nhóm vẫn nhận ciphertext và tự chứng minh không giải mã được.

Tham khảo thư viện: [Authenticated encryption — cryptography](https://cryptography.io/en/latest/hazmat/primitives/aead/).

### 5. ABAC và enrollment

Key Server kiểm tra credential enrollment của client trước khi nhận Join/Leave/PUBLISH. Subject Role lấy từ danh sách cấp sẵn; Action và giờ mô phỏng được policy kiểm tra. Nếu DENY, không sinh ciphertext và không tăng bộ đếm message.

Các lệnh supervisor như INSTALL/INIT là **control plane tin cậy trên localhost**. Cấp key ban đầu/leaf key được mô phỏng bằng enrollment nội bộ, chưa có TLS/PKI để bảo vệ khi đưa qua mạng LAN. Dashboard/API này là công cụ thực hành có quyền điều khiển cluster, không phải dịch vụ security production. Group key không cung cấp chữ ký định danh từng sender; demo chỉ phát ciphertext từ controller đã áp dụng policy, không triển khai TESLA hoặc chữ ký nguồn.

### 6. Kiểm chứng và giới hạn

Các kiểm thử kiểm tra Join không đọc được quá khứ, Leave không đọc được tương lai, client còn lại cùng root fingerprint, nhánh không liên quan không đổi, rejoin nhận leaf mới, rời hết nhóm rồi Join lại, mất rekey fail-closed, ABAC đúng biên 08:00/18:00, sai Role/Action, credential sai, ciphertext/AAD bị sửa và HTTP validation. Kiểm tra trình duyệt thực hiện các demo, thao tác thủ công và bố cục laptop/mobile.

Tài liệu dùng tên theo hành vi để tránh nhầm thuật ngữ: **Join: không đọc quá khứ; Leave: không đọc tương lai**. Một số slide dùng tên forward/backward khác quy ước tài liệu group-key khác; kết quả kiểm chứng ở đây là hành vi cụ thể.

Giữ khóa cũ ở client rời nhóm để kiểm chứng; client đang hoạt động chỉ giữ current path keys. Không có lưu bền, database, PKI, network partition recovery hoặc đảm bảo an toàn khi kẻ tấn công chiếm Key Server/control plane.

## Cấu trúc folder

```text
lab10/
├── app.py                # Flask API, mở dashboard localhost:5110
├── engine.py             # LKH controller, client, ABAC, các tình huống
├── crypto.py             # AES-256-GCM và fingerprint
├── core.py               # TCP JSON, multiprocessing, log và RPC
├── templates/index.html  # Frontend HTML
├── static/app.js         # Frontend: cây khóa, điều khiển, inspector, trace
├── static/style.css      # Nền tối, một màn hình, mobile tabs
├── requirements.txt
└── README.md             # Cách chạy, ví dụ và báo cáo thiết kế
```

## Minh chứng

- [Ảnh chụp thực nghiệm](evidence/demo.png)
- [Trace đổi khóa và ABAC](evidence/group-rekey-abac-trace.json)
- [Ảnh đổi khóa sau Join](evidence/demo-join.png)
- [Ảnh kiểm tra quyền ABAC](evidence/demo-abac.png)
- [Nhật ký console](evidence/console.txt)
