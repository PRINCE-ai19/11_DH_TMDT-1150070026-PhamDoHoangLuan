import csv
import json
import os
from datetime import datetime

# 1. THIẾT LẬP ĐƯỜNG DẪN TỆP ĐẦU VÀO VÀ ĐẦU RA
BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
INPUT_CSV = os.path.join(BASE_DIR, "data", "raw_logs", "IanArffDataset.csv")
OUTPUT_JSON = os.path.join(BASE_DIR, "data", "raw_logs", "raw_ics_logs.json")

# 2. BẢNG ÁNH XẠ NHÃN TẤN CÔNG MSU SANG MITRE ATT&CK FOR ICS

def get_attack_info(class_label: int, function_code: int, error_flag: int, exception_code: int):
    """
    Quy đổi nhãn số (0 - 35) của MSU sang mã kỹ thuật MITRE ATT&CK for ICS
    và sinh thông điệp ngữ cảnh tương ứng.
    """
    # Trạng thái bình thường
    if class_label == 0:
        return {
            "technique": "BENIGN",
            "status": "NORMAL",
            "message": f"Read Holding Registers (Đọc áp suất cảm biến định kỳ - FC={function_code})"
        }
     # Nhóm 1: Can thiệp lệnh điều khiển trái phép (MSCI & MFCI)
    if class_label in [7, 8, 9, 10, 19, 20]:
        return {
            "technique": "T0855",
            "status": "ATTACK",
            "message": f"Unauthorized Command Message (Ghi đè cưỡng bức van xả khẩn cấp - FC={function_code})"
        }
    # Nhóm 2: Sửa đổi tham số giới hạn an toàn (MPCI)
    if class_label in [11, 12, 13, 14, 15, 16, 17, 18]:
        return {
            "technique": "T0836",
            "status": "ATTACK",
            "message": f"Modify Parameter (Thay đổi ngưỡng áp suất Setpoint/PID trái phép - FC={function_code})"
        }
      # Nhóm 3: Tấn công từ chối dịch vụ (DoS)
    if class_label in [21, 22, 24, 25, 26, 27]:
        return {
            "technique": "T0814",
            "status": "ATTACK",
            "message": f"Denial of Service (Gửi bão truy vấn gây nghẽn điều khiển PLC - FC={function_code})"
        }
      # Nhóm 4: Do thám và quét thiết bị (Reconnaissance)
    if class_label in [23, 28, 29, 30, 31, 32, 33, 34, 35]:
        return {
            "technique": "T0846",
            "status": "ATTACK",
            "message": f"Remote System Discovery (Quét dò địa chỉ thanh ghi & Device ID - FC={function_code})"
        }
    # Mặc định cho các lớp thao túng dữ liệu khác
    return {
        "technique": "T0815",
        "status": "ATTACK",
        "message": f"Manipulation of View (Làm sai lệch giá trị phản hồi đo đạc - FC={function_code})"
    }

# 3. THUẬT TOÁN ĐỌC DỮ LIỆU & TRÍCH XUẤT MẪU 1.000 SỰ KIỆN

def sample_and_convert():
    print("=" * 75)
    print(" BẮT ĐẦU TRÍCH XUẤT & CHUẨN HÓA DATASET THỰC TẾ MSU SCADA GAS PIPELINE")
    print("=" * 75)

    if not os.path.exists(INPUT_CSV):
        print(f" LỖI: Không tìm thấy file {INPUT_CSV}")
        print("Vui lòng tải file IanArffDataset.csv vào đúng thư mục data/raw_logs/ trước!")
        return

    TARGET_BENIGN = 800   # 800 sự kiện bình thường
    TARGET_ATTACK = 200   # 200 sự kiện tấn công đa dạng

    benign_list = []
    attack_list = []

    print(f" Đang đọc dữ liệu từ: {INPUT_CSV} ...")

    with open(INPUT_CSV, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        for row in reader:
            if not row or len(row) < 20:
                continue

            try:
                # Trích xuất các trường quan trọng nhất
                address = int(row[0])
                fc = int(row[1])
                length = int(row[2])
                setpoint = row[3] if row[3] != "?" else None
                pressure = row[13] if row[13] != "?" else None
                epoch_time = int(row[16])
                error_flag = int(row[17])
                exception_code = int(row[18])
                class_label = int(row[19])
            except ValueError:
                continue
    # Đổi thời gian Epoch sang định dạng ngày giờ chuẩn ISO 8601
            dt = datetime.fromtimestamp(epoch_time)
            iso_time = dt.isoformat()

    # Phân tích thông tin theo nhãn lớp
            info = get_attack_info(class_label, fc, error_flag, exception_code)
    # Thiết lập mô hình IP phân vùng an ninh theo Purdue Model
            if info["technique"] == "BENIGN":
                src_ip = "192.168.1.10"  # Máy trạm MTU phòng điều hành (Level 2)
                dst_ip = "192.168.1.50"  # Trạm RTU/PLC điều khiển van (Level 1)
            else:
                src_ip = "10.0.0.99"     # Địa chỉ kẻ tấn công ngoài mạng tin cậy (External/Purdue L3)
                dst_ip = "192.168.1.50"  # Nhắm vào RTU/PLC hiện trường

            event_record = {
                "time": iso_time,
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "protocol": "Modbus/TCP",
                "function_code": fc,
                "message": info["message"],
                "ground_truth_technique": info["technique"],
                "status": info["status"],
                "msu_class": class_label,
                "measured_pressure": pressure,
                "setpoint": setpoint
            }
    # Gom nhóm mẫu theo tỷ lệ chuẩn
            if class_label == 0 and len(benign_list) < TARGET_BENIGN:
                benign_list.append(event_record)
            elif class_label != 0 and len(attack_list) < TARGET_ATTACK:
                attack_list.append(event_record)

    # Dừng vòng lặp khi đã thu thập đủ 1.000 mẫu
            if len(benign_list) >= TARGET_BENIGN and len(attack_list) >= TARGET_ATTACK:
                break
    # Gộp 2 tập và sắp xếp theo đúng thứ tự thời gian tăng dần
    all_events = benign_list + attack_list
    all_events.sort(key=lambda x: x["time"])

    # Đánh số ID thứ tự cho từng sự kiện
    for idx, ev in enumerate(all_events, start=1):
        ev["id"] = f"MSU_{idx:04d}"

          # 4. GHI DỮ LIỆU ĐÃ CHUẨN HÓA RA FILE JSON
    output_dir = os.path.dirname(OUTPUT_JSON)
    if not os.path.exists(output_dir):
        os.makedirs(output_dir)

    with open(OUTPUT_JSON, "w", encoding="utf-8") as f:
        json.dump(all_events, f, ensure_ascii=False, indent=4)

    print("\n" + "=" * 75)
    print(f"✅ ĐÃ TRÍCH XUẤT THÀNH CÔNG {len(all_events)} SỰ KIỆN LOG THỰC TẾ:")
    print(f"   • Số sự kiện bình thường (Benign):  {len(benign_list)} dòng (80.0%)")
    print(f"   • Số sự kiện tấn công (Attack):     {len(attack_list)} dòng (20.0%)")
    print(f"📁 Tệp kết quả đã lưu tại:")
    print(f"   👉 {OUTPUT_JSON}")
    print("=" * 75)

if __name__ == "__main__":
    sample_and_convert()





