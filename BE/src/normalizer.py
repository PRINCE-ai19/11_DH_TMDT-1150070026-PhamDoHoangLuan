import json
import os

class ICSLogNormalizer:
    def __init__(self, raw_log_path: str):
        self.raw_log_path = raw_log_path

    def load_and_normalize(self) -> list:
        """
       Đọc tệp log thô và chuẩn hóa từng sự kiện thành dictionary đồng nhất
        """
         # Kiểm tra tính tồn tại của tệp dữ liệu
        if not os.path.exists(self.raw_log_path):
            raise FileNotFoundError(
                f" LỖI NORMALIZER: Không tìm thấy file dữ liệu tại:\n  {self.raw_log_path}\n"
                f"Vui lòng chạy script 'python data/raw_logs/convert_msu_data.py' trước để tạo file!"
            )
         # Đọc tệp JSON an toàn
        try:
            with open(self.raw_log_path, "r", encoding="utf-8") as f:
                raw_data = json.load(f)
        except json.JSONDecodeError as e:
            raise ValueError(f" LỖI NORMALIZER: Tệp JSON bị hỏng hoặc sai định dạng: {e}")

        if not isinstance(raw_data, list):
            raise ValueError(" LỖI NORMALIZER: Cấu trúc dữ liệu trong file JSON phải là một danh sách (list) các sự kiện!")

        normalized_events = []

       # 3. Chuẩn hóa từng sự kiện
        for idx, log in enumerate(raw_data, start=1):
            # Ép kiểu an toàn cho function_code (bảo đảm là số nguyên hoặc None)
            raw_fc = log.get("function_code")
            try:
                fc = int(raw_fc) if raw_fc is not None and str(raw_fc).strip() != "" else None
            except (ValueError, TypeError):
                fc = None

            # Chuẩn hóa trạng thái (viết hoa, mặc định là UNKNOWN)
            status = str(log.get("status", "UNKNOWN")).upper()

            # Chuẩn hóa giao thức (mặc định là Modbus/TCP)
            protocol = str(log.get("protocol", "Modbus/TCP")).strip()

            event = {
                # Các trường định danh & thời gian
                "event_id": log.get("id") or f"EVENT_{idx:04d}",
                "timestamp": log.get("time") or "",

                # Các trường mạng & phân vùng Purdue
                "source_ip": log.get("src_ip", "UNKNOWN"),
                "dest_ip": log.get("dst_ip", "UNKNOWN"),
                "protocol": protocol,

                # Các trường ứng dụng Modbus
                "function_code": fc,
                "message": log.get("message", "").strip(),
                "status": status,

                # Các trường tri thức & đối soát (Ground Truth)
                "ground_truth_technique": log.get("ground_truth_technique", "UNKNOWN"),
                "msu_class": log.get("msu_class"),

                # Các trường vật lý đường ống khí gas (Sensor / Actuator)
                "measured_pressure": log.get("measured_pressure"),
                "setpoint": log.get("setpoint")
            }
            normalized_events.append(event)

        return normalized_events

    def get_summary(self) -> dict:
        """
        Trả về thông tin tóm tắt nhanh về tập dữ liệu log đã chuẩn hóa
        """
        events = self.load_and_normalize()
        total = len(events)
        benign_count = sum(1 for e in events if e.get("ground_truth_technique") == "BENIGN")
        attack_count = total - benign_count

        return {
            "total_events": total,
            "benign_events": benign_count,
            "attack_events": attack_count,
            "benign_percentage": f"{(benign_count / total * 100):.1f}%" if total > 0 else "0%",
            "attack_percentage": f"{(attack_count / total * 100):.1f}%" if total > 0 else "0%"
        }
