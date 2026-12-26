from src.normalizer import ICSLogNormalizer
from src.stix_loader import STIXKnowledgeBase
from src.mapping_engine import ICSMappingEngine
import os

def main():
    print(" Đang khởi chạy Hệ thống Ánh xạ Sự kiện ICS sang MITRE ATT&CK...")
    
    # 1. Khởi tạo & Nạp dữ liệu
    #stix_path = r"D:\MonCho\data\stix_data\ics-attack.json"
    #raw_log_path = r"D:\MonCho\data\raw_logs\raw_ics_logs.json"

    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    stix_path = os.path.join(BASE_DIR, "data", "stix_data", "ics-attack.json")
    raw_log_path = os.path.join(BASE_DIR, "data", "raw_logs", "raw_ics_logs.json")
    

    kb = STIXKnowledgeBase(stix_path)
    normalizer = ICSLogNormalizer(raw_log_path)
    engine = ICSMappingEngine(kb)

    # 2. Đọc & Chuẩn hóa Log
    events = normalizer.load_and_normalize()
    print(f" Đã nạp thành công {len(events)} sự kiện log thô.\n")

    # 3. Ánh xạ & Hiển thị kết quả
    print("=" * 70)
    print(" KẾT QUẢ ÁNH XẠ SỰ KIỆN LOG SANG MITRE ATT&CK FOR ICS")
    print("=" * 70)

    for event in events:
        result = engine.map_event(event)
        print(f"   Event ID: {result['event_id']} | Time: {result['timestamp']}")
        print(f"   Nguồn: {result['source_ip']} ({result['protocol']})")
        print(f"   Mã Technique: [{result['technique_id']}] - {result['technique_name']}")
        print(f"   Tactics: {', '.join(result['tactics'])}")
        print(f"   Độ tin cậy (Confidence): {result['confidence_score']}")
        print("-" * 70)

if __name__ == "__main__":
    main()