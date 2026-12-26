import json
import os
import random
from datetime import datetime, timedelta

RANDOM_SEED = 42
random.seed(RANDOM_SEED)

# Đường dẫn lưu file log thô
# output_dir = r"D:\MonCho\data\raw_logs"
# output_file = os.path.join(output_dir, "raw_ics_logs.json")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
output_dir = os.path.join(BASE_DIR, "data", "raw_logs")
output_file = os.path.join(output_dir, "raw_ics_logs.json")

# Danh sách các sự kiện log thô giả lập (gồm cả hoạt động bình thường & tấn công ICS)
start_time = datetime(2026, 10, 10, 8, 0, 0)
logs = []
event_counter = 1

# Sinh 32 sự kiện bình thường (Benign background traffic - 80%)
normal_messages = [
    (3, "Read Holding Registers (Đọc áp suất lò hơi định kỳ)", "NORMAL"),
    (4, "Read Input Registers (Đọc cảm biến nhiệt độ bể chứa)", "NORMAL"),
    (1, "Read Coils (Kiểm tra trạng thái đóng/mở van cấp nước)", "NORMAL"),
    (2, "Read Discrete Inputs (Kiểm tra cảm biến báo cháy)", "NORMAL")
]

for i in range(32):
    t = start_time + timedelta(minutes=i * 2)
    fc, msg, status = random.choice(normal_messages)
    logs.append({
        "id": f"LOG_{event_counter:03d}",
        "time": t.isoformat(),
        "src_ip": f"192.168.1.{random.randint(10, 20)}",
        "dst_ip": f"192.168.1.{random.randint(50, 60)}",
        "protocol": "Modbus/TCP",
        "function_code": fc,
        "message": msg,
        "ground_truth_technique": "BENIGN",
        "status": status
    })
    event_counter += 1

# Chèn 8 sự kiện tấn công ICS theo chuỗi thời gian (Attack Kill Chain - 20%)

attack_scenarios = [
    #  Xâm nhập ban đầu qua Remote Service
    (65, "10.0.0.99", "192.168.1.50", "SSH", None, 
     "Remote login attempt from external IP to Engineer Workstation", "T0886", "SUSPICIOUS"),
    (67, "10.0.0.99", "192.168.1.50", "SSH", None, 
     "Remote login successful from external untrusted network", "T0886", "ATTACK"),

    #  Can thiệp lệnh điều khiển trái phép (Unauthorized Command)
    (70, "192.168.1.99", "192.168.1.100", "Modbus/TCP", 5, 
     "Write Single Coil address 0x0001 val 0xFF00 (Ghi đè mở van xả khẩn cấp)", "T0855", "ATTACK"),
    (72, "192.168.1.99", "192.168.1.100", "Modbus/TCP", 15, 
     "Write Multiple Coils address 0x0010 (Đảo trạng thái hàng loạt rơ-le an toàn)", "T0855", "ATTACK"),

    #  Thay đổi tham số an toàn thiết bị (Modify Parameter)
    (75, "192.168.1.99", "192.168.1.101", "Modbus/TCP", 22, 
     "Mask Write Register (Sửa đổi giá trị ngưỡng ngắt nhiệt độ lò hơi lên 999°C)", "T0836", "ATTACK"),
    (77, "192.168.1.99", "192.168.1.101", "Modbus/TCP", 6, 
     "Write Single Register (Thay đổi tham số tần số quay của tuabin)", "T0836", "ATTACK"),

    # Từ chối dịch vụ làm tê liệt đáp ứng an toàn (Denial of Service)
    (80, "10.0.0.99", "192.168.1.100", "TCP", None, 
     "SYN Flood attack targeting PLC Modbus Port 502", "T0814", "ATTACK"),
    (82, "10.0.0.99", "192.168.1.101", "Modbus/TCP", None, 
     "Connection reset storm causing denial of service on safety controller", "T0814", "ATTACK"),
]

for m_offset, src, dst, proto, fc, msg, gt, status in attack_scenarios:
    t = start_time + timedelta(minutes=m_offset)
    logs.append({
        "id": f"LOG_{event_counter:03d}",
        "time": t.isoformat(),
        "src_ip": src,
        "dst_ip": dst,
        "protocol": proto,
        "function_code": fc,
        "message": msg,
        "ground_truth_technique": gt,
        "status": status
    })
    event_counter += 1


# Sắp xếp các sự kiện theo đúng thứ tự thời gian
logs.sort(key=lambda x: x["time"])

# Ghi dữ liệu ra file
if not os.path.exists(output_dir):
    os.makedirs(output_dir)

with open(output_file, "w", encoding="utf-8") as f:
    json.dump(logs, f, ensure_ascii=False, indent=4)

print(f"[SEED={RANDOM_SEED}] Đã sinh thành công {len(logs)} sự kiện log (32 Benign + 8 Attack) tại:")
print(f"{output_file}")
