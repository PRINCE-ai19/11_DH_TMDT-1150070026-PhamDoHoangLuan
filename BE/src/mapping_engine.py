
class ICSMappingEngine:
    # Định nghĩa ranh giới mạng điều khiển tin cậy (Purdue Level 1 & 2)
    TRUSTED_SUBNET = "192.168.1."

    def __init__(self, stix_kb):
        self.kb = stix_kb

    def is_outside_trust_boundary(self, ip_address: str) -> bool:
        """Kiểm tra xem địa chỉ IP có nằm ngoài ranh giới tin cậy OT hay không"""
        if not ip_address:
            return True
        return not ip_address.startswith(self.TRUSTED_SUBNET)


    def sanitize_ip(self, ip_address: str) -> str:
        """Làm sạch/Ẩn danh địa chỉ IP để bảo vệ quyền riêng tư (Privacy)"""
        if not ip_address or ip_address == "UNKNOWN":
            return "UNKNOWN"
        parts = ip_address.split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.***"
        return ip_address


    def map_event(self, event: dict) -> dict:
        """
        Ánh xạ một sự kiện log sang mã Technique MITRE ATT&CK và tính Confidence Score
        """
        fc = event.get("function_code")
        msg = event.get("message", "").lower()
        src_ip = event.get("source_ip", "")
        proto = event.get("protocol", "")

        mapped_id = "BENIGN"
        confidence = 0.99
        rationale = "Hoạt động vận hành đọc thông số định kỳ bình thường"


        # LUẬT 1: Vi phạm ranh giới tin cậy -> T0886 Remote Services
        if ("remote login" in msg or proto == "SSH") and self.is_outside_trust_boundary(src_ip):
            mapped_id = "T0886"
            confidence = 0.92
            rationale = f"Phát hiện kết nối từ xa từ IP ngoài ranh giới tin cậy ({src_ip})"

         # LUẬT 2: Do thám thiết bị & Quét thanh ghi -> T0846 Remote System Discovery
        elif fc == 43 or "device identification" in msg or "discovery" in msg or "scan" in msg:
            mapped_id = "T0846"
            confidence = 0.94
            rationale = f"Truy vấn thông tin nhận dạng vi xử lý PLC/RTU bất thường (Modbus FC={fc})"

         # LUẬT 3: Tấn công từ chối dịch vụ -> T0814 Denial of Service
        elif "denial of service" in msg or "dos" in msg or "flood" in msg or "busy" in msg or fc == 0:
            mapped_id = "T0814"
            confidence = 0.91
            rationale = "Phát hiện lưu lượng bất thường hoặc bão truy vấn gây nghẽn điều khiển PLC"

        # LUẬT 4: Can thiệp lệnh điều khiển trái phép -> T0855 Unauthorized Command Message
        elif fc in [5, 15] or "unauthorized command" in msg or "write coil" in msg:
            mapped_id = "T0855"
            confidence = 0.95
            rationale = f"Gửi lệnh ghi đè trạng thái Relay/Van xả khẩn cấp (Modbus FC={fc})"

        # LUẬT 5: Sửa đổi tham số an toàn thiết bị -> T0836 Modify Parameter
        elif fc in [6, 16, 22, 23] or "modify parameter" in msg or "setpoint" in msg:
            mapped_id = "T0836"
            confidence = 0.96
            rationale = f"Gửi lệnh ghi đè thanh ghi cài đặt áp suất ngưỡng hoặc tham số PID (Modbus FC={fc})"

        # LUẬT 6: Làm sai lệch dữ liệu đo đạc -> T0815 Manipulation of View
        elif "manipulation of view" in msg or "falsif" in msg:
            mapped_id = "T0815"
            confidence = 0.93
            rationale = "Phát hiện dữ liệu đo đạc cảm biến bị thao túng sai lệch so với vật lý"

         # LUẬT 7: Đọc thông số định kỳ bình thường (FC 1, 2, 3, 4)
        elif fc in [1, 2, 3, 4] or "read" in msg:
            mapped_id = "BENIGN"
            confidence = 0.99
            rationale = f"Bản tin đọc dữ liệu cảm biến áp suất hợp lệ (Modbus FC={fc})"

         # Tra cứu thông tin bổ sung từ STIX Knowledge Base
        tech_info = self.kb.get_technique(mapped_id) if mapped_id != "BENIGN" else None
        # Trả về kết quả hoàn chỉnh (Hỗ trợ cả source_ip và source_ip_sanitized)
        sanitized_ip = self.sanitize_ip(src_ip)
        return {
            "event_id": event.get("event_id"),
            "timestamp": event.get("timestamp"),
            "source_ip": sanitized_ip,
            "source_ip_sanitized": sanitized_ip,
            "protocol": proto,
            "technique_id": mapped_id,
            "technique_name": tech_info["name"] if tech_info else "Hoạt động bình thường (Benign)",
            "tactics": tech_info["tactics"] if tech_info else ["Normal Operations"],
            "confidence_score": confidence,
            "confidence_percentage": f"{int(confidence * 100)}%",
            "rationale": rationale
        }
