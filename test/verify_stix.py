import json
import os

# stix_path = r"D:\MonCho\data\stix_data\ics-attack.json"
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
stix_path = os.path.join(BASE_DIR, "data", "stix_data", "ics-attack.json")

if os.path.exists(stix_path):
    print("Tìm thấy tệp dữ liệu STIX!")
    with open(stix_path, "r", encoding="utf-8") as f:
        data = json.load(f)
    
    objects = data.get("objects", [])
    print(f"Tổng số đối tượng STIX trong file: {len(objects)}")
    
    # Đếm số lượng kỹ thuật tấn công (attack-pattern)
    techniques = [obj for obj in objects if obj.get("type") == "attack-pattern"]
    print(f"Số lượng Kỹ thuật tấn công (ICS Techniques): {len(techniques)}")
else:
    print(" Không tìm thấy tệp! Vui lòng kiểm tra lại đường dẫn.")
