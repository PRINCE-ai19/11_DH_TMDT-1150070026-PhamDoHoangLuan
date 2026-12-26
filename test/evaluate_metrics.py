import os
import sys
import time
import json

# Cấu hình xuất tiếng Việt an toàn trên console Windows
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")

# Thiết lập đường dẫn thư mục gốc
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.append(os.path.join(BASE_DIR, "BE"))

from src.stix_loader import STIXKnowledgeBase
from src.normalizer import ICSLogNormalizer
from src.mapping_engine import ICSMappingEngine

def evaluate():
    stix_path = os.path.join(BASE_DIR, "data", "stix_data", "ics-attack.json")
    raw_log_path = os.path.join(BASE_DIR, "data", "raw_logs", "raw_ics_logs.json")

    print("=" * 80)
    print(" BẮT ĐẦU CHẠY THỰC NGHIỆM ĐÁNH GIÁ CHỈ SỐ HỆ THỐNG ĐỀ TÀI DT052")
    print(" Dữ liệu kiểm thử: 1.000 sự kiện log thực tế MSU SCADA Gas Pipeline")
    print("=" * 80)

   # Khởi tạo Pipeline
    kb = STIXKnowledgeBase(stix_path)
    normalizer = ICSLogNormalizer(raw_log_path)
    engine = ICSMappingEngine(kb)


    #  Đọc và chuẩn hóa dữ liệu
    events = normalizer.load_and_normalize()
    total_events = len(events)
    print(f" Đã nạp thành công {total_events} sự kiện log từ tập kiểm thử chuẩn hóa.\n")

    # Đo thời gian xử lý tự động (Automated Processing Time)
    start_time = time.perf_counter()
    results = [engine.map_event(e) for e in events]
    total_processing_time = time.perf_counter() - start_time
    avg_time_per_event = total_processing_time / total_events if total_events > 0 else 0

    # Trích xuất Ground Truth để đối soát
    with open(raw_log_path, "r", encoding="utf-8") as f:
        raw_data = json.load(f)
    gt_map = {item["id"]: item.get("ground_truth_technique", "UNKNOWN") for item in raw_data}

    true_positives = 0
    false_positives = 0
    true_negatives = 0
    false_negatives = 0

    detected_techniques = set()
    # kỹ thuật tấn công mục tiêu trong bộ dữ liệu MSU Gas Pipeline
    target_attack_techniques = {"T0855", "T0836", "T0814", "T0846"}

    # Thống kê chi tiết theo từng kỹ thuật
    tech_stats = {t: {"correct": 0, "total": 0} for t in target_attack_techniques}


    for res in results:
        eid = res["event_id"]
        pred = res["technique_id"]
        actual = gt_map.get(eid, "UNKNOWN")

        if actual != "BENIGN":
            # Cập nhật số lượng sự kiện tấn công thực tế
            if actual in tech_stats:
                tech_stats[actual]["total"] += 1

            if pred == actual:
                true_positives += 1
                detected_techniques.add(pred)
                if actual in tech_stats:
                    tech_stats[actual]["correct"] += 1
            else:
                false_negatives += 1
        else:
            # Sự kiện thực tế là bình thường
            if pred == "BENIGN":
                true_negatives += 1
            else:
                false_positives += 1

    # Tính toán các chỉ số cốt lõi
    total_alerts_raised = true_positives + false_positives
    precision = (true_positives / total_alerts_raised * 100) if total_alerts_raised > 0 else 0
    coverage = (len(detected_techniques) / len(target_attack_techniques) * 100) if target_attack_techniques else 0

    # Ước lượng thời gian chuyên gia tiết kiệm được (10 phút = 600 giây/log)
    manual_time_sec = total_events * 600
    time_saved_percent = ((manual_time_sec - total_processing_time) / manual_time_sec) * 100

    benign_count = sum(1 for v in gt_map.values() if v == "BENIGN")
    attack_count = total_events - benign_count

    #  In bảng kết quả chi tiết
    print("KẾT QUẢ ĐỐI SOÁT CHI TIẾT THEO TỪNG KỸ THUẬT ATT&CK FOR ICS:")
    print("-" * 80)
    print(f"{'Mã Kỹ thuật':<12} | {'Tên Kỹ thuật':<32} | {'Phát hiện đúng':<16} | {'Độ chính xác'}")
    print("-" * 80)

    tech_names = {
        "T0855": "Unauthorized Command Message",
        "T0836": "Modify Parameter",
        "T0814": "Denial of Service",
        "T0846": "Remote System Discovery"
    }

    for t in sorted(target_attack_techniques):
        c = tech_stats[t]["correct"]
        tot = tech_stats[t]["total"]
        pct = (c / tot * 100) if tot > 0 else 0
        print(f"{t:<12} | {tech_names.get(t, ''):<32} | {c:>4}/{tot:<4} sự kiện | {pct:>6.2f}%")

    print("-" * 80)
    print("\n" + "=" * 80)
    print(" BẢNG TỔNG KẾT 3 CHỈ SỐ CỐT LÕI (CORE EVALUATION METRICS)")
    print("=" * 80)
    print(f"1. Tổng số sự kiện kiểm thử:          {total_events} ({benign_count} Benign + {attack_count} Attack)")
    print(f"2. Mapping Precision (Độ chính xác):    {precision:.2f}% ({true_positives}/{total_alerts_raised} alerts chính xác)")
    print(f"3. Technique Coverage (Độ bao phủ):     {coverage:.2f}% ({len(detected_techniques)}/{len(target_attack_techniques)} kỹ thuật: {', '.join(sorted(detected_techniques))})")
    print(f"4. Tổng thời gian máy tính xử lý:      {total_processing_time:.4f} giây ({avg_time_per_event*1000:.3f} ms/event)")
    print(f"5. Thời gian chuyên gia SOC ước tính:  {manual_time_sec / 3600:.1f} giờ ({manual_time_sec:,.0f} giây)")
    print(f"6. Analyst Time Saved (Tiết kiệm):     {time_saved_percent:.4f}%")
    print("=" * 80)

if __name__ == "__main__":
    evaluate()
