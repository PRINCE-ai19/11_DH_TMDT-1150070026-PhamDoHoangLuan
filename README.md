# Hệ Thống Chuyển Đổi Log Công Nghiệp Thành Tình Báo Mối Đe Dọa Theo Chuẩn MITRE ATT&CK (`ICS-CTI Mapper`)

**Đồ án môn học:** An toàn và Bảo mật Hệ thống Thông tin (Năm học 2025–2026)  
**Mã đề tài:** `DT052` — *Phân tích sự kiện ICS theo MITRE ATT&CK for ICS*  
**Giảng viên hướng dẫn:** ThS. Phạm Trọng Huynh  
**Sinh viên thực hiện:** Phạm Đỗ Hoàng Luân — **MSSV:** `1150070026` — **Lớp:** `11_ĐH_TMĐT`  
**Trường:** Đại học Tài nguyên và Môi trường TP. Hồ Chí Minh (HUNRE)  
**Bài báo nền tảng (Q1 Oxford Academic):** Chon Abraham, France Bélanger, Sally Daultrey (2025), *"Promoting research on cyber threat intelligence sharing in ecosystems"*, *Journal of Cybersecurity*, Vol. 11, Issue 1, `tyaf016`, DOI: `10.1093/cybsec/tyaf016`.

---

## 1. Giới thiệu tổng quan

**ICS-CTI Mapper** là hệ thống nguyên mẫu thực nghiệm hiện thực hóa khung lý thuyết 10 yếu tố chia sẻ Tình báo mối đe dọa mạng (*Cyber Threat Intelligence — CTI*) từ công trình Q1 của Abraham et al. (2025) vào môi trường mạng điều khiển công nghiệp (**OT/ICS — Giao thức Modbus/TCP**).

Hệ thống giải quyết bài toán chuyển đổi các bản ghi gói tin công nghiệp thô (*Threat Information*) thành các bản tin tình báo có ngữ cảnh hành động (*Actionable CTI*) theo chuẩn **OASIS STIX 2.1 / MITRE ATT&CK for ICS v19.2**, đồng thời tự động chấm điểm tin cậy động (*Dynamic Confidence Scoring*), ẩn danh hóa địa chỉ IP nội bộ theo chuẩn **TLP:AMBER**, dựng dòng thời gian chiến dịch tấn công (*Kill-Chain Incident Timeline*) và xuất tệp cấu hình trực quan hóa **MITRE ATT&CK Navigator Layer v4.5**.

---

## 2. Cấu trúc thư mục dự án

```text
11_DH_TMDT-1150070026-PhamDoHoangLuan/
├── src/                                # Mã nguồn chính của hệ thống ICS-CTI Mapper
│   ├── __init__.py                     # Khởi tạo package
│   ├── stix_loader.py                  # Nạp & truy vấn O(1) cơ sở tri thức MITRE ATT&CK STIX 2.1
│   ├── prepare_data.py                 # Làm sạch, khử trùng lặp chống rò rỉ & chia tập 80/20 (seed=42)
│   ├── baselines.py                    # 3 phương pháp cơ sở (FC Rules, Naive SIEM Write, Z-score)
│   ├── variant.py                      # Phương pháp Context-Aware ICS Mapper, Ablation, CI & McNemar
│   ├── timeline_logger.py              # Dựng Kill-Chain Timeline, Navigator Layer & Structured CTI Logger
│   └── cli.py                          # Giao diện dòng lệnh & Bảng điều khiển phân tích sự cố
├── BE/                                 # Bản nguyên mẫu ban đầu (giữ tương thích ngược)
├── data/                               # Dữ liệu tri thức STIX & tập dữ liệu thực nghiệm MSU SCADA
│   ├── stix_data/ics-attack.json       # MITRE ATT&CK for ICS v19.2 (STIX 2.1 Bundle)
│   ├── raw_logs/IanArffDataset.csv     # Tập dữ liệu gốc MSU SCADA Gas Pipeline (274.628 bản ghi)
│   └── processed/                      # Dữ liệu sạch sau khử trùng lặp (37.548 mẫu duy nhất)
│       ├── train.jsonl                 # Tập huấn luyện (30.037 mẫu - 80%, seed=42)
│       └── test.jsonl                  # Tập kiểm thử độc lập (7.511 mẫu - 20%, overlap=0)
├── results/                            # Kết quả thực nghiệm, thống kê EDA, Manifest & Artifact JSON
│   ├── eda.json                        # Thống kê khám phá dữ liệu (EDA)
│   ├── manifest.json                   # Checksum SHA-256, phiên bản, giấy phép & kiểm chứng rò rỉ
│   ├── baseline_evaluation.json        # Kết quả đánh giá 3 phương pháp Baseline (3 lần chạy)
│   ├── variant_evaluation.json         # Kết quả Hybrid, Ablation Study, Bootstrap 95% CI & McNemar
│   ├── incident_timeline.json          # Dòng thời gian chiến dịch tấn công theo Kill-Chain
│   ├── attck_navigator_layer.json      # Tệp cấu hình trực quan hóa MITRE ATT&CK Navigator v4.5
│   └── pipeline_overhead.json          # Kết quả đo chi phí hiệu năng ghi log CTI có cấu trúc
├── tests/                              # Bộ kiểm thử tự động Pytest (18 kịch bản Unit/Integration/Negative)
│   └── test_ics_pipeline.py
├── Bai_bao/tyaf016.pdf                 # Bài báo khoa học nền tảng Q1 Oxford Academic (2025)
├── requirements.txt                    # Danh sách thư viện Python cần thiết
└── README.md                           # Tài liệu hướng dẫn cài đặt và tái lập thực nghiệm
```

---

## 3. Hướng dẫn cài đặt và tái lập thực nghiệm từ đầu

### Bước 1: Yêu cầu môi trường & Cài đặt thư viện
* Python `3.10+` (đã kiểm thử trên Python `3.13.2` / Windows 10/11).
```bash
pip install -r requirements.txt
```

### Bước 2: Kiểm tra cơ sở tri thức STIX 2.1 và Tiền xử lý dữ liệu
```bash
python src/cli.py stix-info
python -m src.prepare_data
```

### Bước 3: Chạy bộ kiểm thử tự động Pytest (18 kịch bản)
```bash
python -m pytest tests/test_ics_pipeline.py -v
```

### Bước 4: Chạy thực nghiệm đối sánh Baseline, Context-Aware Hybrid & Ablation Study
```bash
python src/cli.py benchmark
python -m src.timeline_logger
```

### Bước 5: Hiển thị bảng điều khiển dòng thời gian sự cố & Minh họa ẩn danh log CTI
```bash
python src/cli.py timeline
python src/cli.py demo-log
```

---

## 4. Tóm tắt kết quả thực nghiệm chính (Tập kiểm thử `N = 7.511`, `SEED = 42`, 3 lần chạy)

| Phương pháp / Cấu hình | Mapping Precision | Attack Recall | F1-score | Technique Coverage | False Alert Rate | Tốc độ (`ms/event`) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `baseline_fc_rules` | 93,55% | 1,44% | 0,0283 | 40,0% | 0,00% | 0,00051 |
| `baseline_siem_write` | 46,44% | 26,65% | 0,3386 | 60,0% | 25,83% | 0,00030 |
| `baseline_stat_zscore` | 92,20% | 16,11% | 0,2743 | 60,0% | 1,58% | 0,00085 |
| `ablation_protocol_only` | 100,00% | 6,45% | 0,1211 | 60,0% | 0,00% | 0,00253 |
| `ablation_no_benign_guards` | 79,34% | 95,98% | 0,8687 | 100,0% | 26,55% | 0,00368 |
| **`variant_context_hybrid` (Đề xuất)** | **99,92%** | **93,08%** | **0,9638** | **100,0%** | **0,09%** | **0,00384** |

* **Khoảng tin cậy Bootstrap 95% (`1.000` lần lấy mẫu, `seed=42`):** Precision `[99,82% – 100,00%]`, Recall `[92,27% – 93,85%]`, F1-score `[0,9593 – 0,9678]`.
* **Thời gian chuyên gia SOC tiết kiệm (*Analyst Time Saved*):** Xử lý tự động toàn bộ `7.511` sự kiện trong `0,0288 giây` so với ước tính `1.251,83 giờ` tra cứu thủ công (**tiết kiệm > 99,999%**).
* **Trực quan hóa MITRE ATT&CK Navigator:** Tải tệp `results/attck_navigator_layer.json` lên [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (`Open Existing Layer -> Upload from local`) để xem bản đồ nhiệt kỹ thuật tấn công ICS.

---

## 5. Ràng buộc an toàn, bảo mật & đạo đức nghiên cứu
* Toàn bộ thực nghiệm chỉ sử dụng bộ dữ liệu học thuật công khai (**MSU SCADA Gas Pipeline**) và gói tri thức mở (**MITRE ATT&CK STIX 2.1**), tuyệt đối không quét hay can thiệp bất kỳ hệ thống công nghiệp thực tế nào.
* Mọi địa chỉ IP xuất hiện trong đầu ra chia sẻ CTI đều được tự động ẩn danh byte định danh thiết bị (`192.168.1.***`) và gắn nhãn `TLP:AMBER`. Không có mật khẩu, API key, token hay thông tin định danh cá nhân (PII) nào trong kho mã nguồn.
