import json
import math
import os
import statistics
import time
from collections import Counter

TARGET_TECHNIQUES = ("T0814", "T0832", "T0836", "T0846", "T0855")


def load_jsonl(filepath: str) -> list:
    with open(filepath, "r", encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


class FunctionCodeRuleMapper:
    """
    Baseline 1 (baseline_fc_rules): Ánh xạ tĩnh dựa thuần túy trên mã hàm Modbus (Function Code).
    Không phân tích địa chỉ trạm, tốc độ lỗi CRC hay thông số vật lý bên trong payload.
    """

    name = "baseline_fc_rules"

    def fit(self, train_events: list) -> None:
        pass

    def map_event(self, event: dict) -> dict:
        fc = event.get("function_code")
        if fc in (43, 171):
            tech, conf, reason = "T0846", 0.85, f"Mã hàm định danh thiết bị Modbus FC={fc}"
        elif fc in (8, 136):
            tech, conf, reason = "T0855", 0.80, f"Mã hàm chẩn đoán/điều khiển đặc quyền FC={fc}"
        elif fc not in (3, 16):
            tech, conf, reason = "T0846", 0.75, f"Mã hàm Modbus ngoài danh mục đọc/ghi chuẩn FC={fc}"
        else:
            tech, conf, reason = "BENIGN", 0.90, f"Mã hàm vận hành tiêu chuẩn FC={fc}"
        return {
            "event_id": event["event_id"],
            "technique_id": tech,
            "confidence_score": conf,
            "rationale": reason,
        }


class NaiveWriteSIEMMapper:
    """
    Baseline 2 (baseline_siem_write): Luật SIEM truyền thống cảnh báo mọi lệnh ghi thanh ghi (FC=16)
    và các mã hàm bất thường, minh họa hiện tượng quá tải cảnh báo giả (Data Dump / Alert Fatigue).
    """

    name = "baseline_siem_write"

    def fit(self, train_events: list) -> None:
        pass

    def map_event(self, event: dict) -> dict:
        fc = event.get("function_code")
        if fc in (43, 171) or fc not in (3, 16, 8, 136):
            tech, conf, reason = "T0846", 0.80, f"Phát hiện mã hàm quét dò thiết bị FC={fc}"
        elif fc in (8, 136):
            tech, conf, reason = "T0855", 0.80, f"Phát hiện mã hàm chẩn đoán trái phép FC={fc}"
        elif fc == 16:
            tech, conf, reason = "T0836", 0.65, "Cảnh báo SIEM cho mọi gói tin ghi thanh ghi FC=16"
        else:
            tech, conf, reason = "BENIGN", 0.85, "Gói tin đọc thanh ghi FC=3"
        return {
            "event_id": event["event_id"],
            "technique_id": tech,
            "confidence_score": conf,
            "rationale": reason,
        }


class StatisticalZScoreMapper:
    """
    Baseline 3 (baseline_stat_zscore): Phát hiện bất thường thống kê dựa trên ngưỡng Z-score (|Z| > 2.5)
    huấn luyện từ tập Train trên 3 biến số liên tục: crc_rate, setpoint và pressure_measurement.
    """

    name = "baseline_stat_zscore"
    Z_THRESHOLD = 2.5

    def __init__(self):
        self.stats = {}

    def fit(self, train_events: list) -> None:
        norm_events = [e for e in train_events if e.get("ground_truth_technique") == "BENIGN"]
        for field in ("crc_rate", "setpoint", "pressure_measurement"):
            vals = [float(e[field]) for e in norm_events if e.get(field) is not None]
            mean = sum(vals) / len(vals) if vals else 0.0
            var = sum((v - mean) ** 2 for v in vals) / len(vals) if vals else 1.0
            std = math.sqrt(var) if var > 1e-9 else 1.0
            self.stats[field] = (mean, std)

    def _zscore(self, field: str, val) -> float:
        if val is None or field not in self.stats:
            return 0.0
        mean, std = self.stats[field]
        return abs(float(val) - mean) / std

    def map_event(self, event: dict) -> dict:
        z_crc = self._zscore("crc_rate", event.get("crc_rate"))
        z_sp = self._zscore("setpoint", event.get("setpoint"))
        z_pr = self._zscore("pressure_measurement", event.get("pressure_measurement"))

        if z_crc > self.Z_THRESHOLD:
            tech, conf, reason = "T0814", 0.78, f"Bất thường thống kê tốc độ CRC (|Z|={z_crc:.2f})"
        elif z_sp > self.Z_THRESHOLD:
            tech, conf, reason = "T0836", 0.74, f"Bất thường thống kê ngưỡng Setpoint (|Z|={z_sp:.2f})"
        elif z_pr > self.Z_THRESHOLD:
            tech, conf, reason = "T0832", 0.76, f"Bất thường thống kê áp suất đo đạc (|Z|={z_pr:.2f})"
        else:
            tech, conf, reason = "BENIGN", 0.85, "Các chỉ số thống kê Z-score nằm trong ngưỡng"
        return {
            "event_id": event["event_id"],
            "technique_id": tech,
            "confidence_score": conf,
            "rationale": reason,
        }


def compute_mapping_metrics(predictions: list, test_events: list, elapsed_sec: float) -> dict:
    """
    Tính bộ chỉ số đánh giá toàn diện cho bài toán ánh xạ sự kiện ICS sang MITRE ATT&CK:
    - Mapping Precision, Attack Mapping Recall, F1-score
    - Technique Coverage (% số kỹ thuật mục tiêu trong tập test được phát hiện chính xác)
    - False Alert Rate (Over-alerting trên dữ liệu Benign)
    - Analyst Time Saved (%) và Chi phí thời gian xử lý (ms/event, events/sec)
    """
    tp = fp = tn = fn = 0
    benign_fp = 0
    wrong_tech_mismatch = 0

    per_tech = {t: {"total": 0, "correct": 0, "predicted": 0} for t in TARGET_TECHNIQUES}

    for pred_obj, ev in zip(predictions, test_events):
        pred = pred_obj["technique_id"]
        gt = ev["ground_truth_technique"]

        if pred in per_tech:
            per_tech[pred]["predicted"] += 1

        if gt != "BENIGN":
            if gt in per_tech:
                per_tech[gt]["total"] += 1
            if pred == gt:
                tp += 1
                if gt in per_tech:
                    per_tech[gt]["correct"] += 1
            elif pred != "BENIGN":
                fp += 1
                fn += 1
                wrong_tech_mismatch += 1
            else:
                fn += 1
        else:
            if pred == "BENIGN":
                tn += 1
            else:
                fp += 1
                benign_fp += 1

    total_events = len(test_events)
    total_attacks = sum(1 for e in test_events if e["ground_truth_technique"] != "BENIGN")
    total_benign = total_events - total_attacks

    precision = (tp / (tp + fp) * 100.0) if (tp + fp) > 0 else 0.0
    recall = (tp / total_attacks * 100.0) if total_attacks > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall) / 100.0) if (precision + recall) > 0 else 0.0
    false_alert_rate = (benign_fp / total_benign * 100.0) if total_benign > 0 else 0.0

    active_targets = [t for t in TARGET_TECHNIQUES if per_tech[t]["total"] > 0]
    covered_targets = [t for t in active_targets if per_tech[t]["correct"] > 0]
    coverage = (len(covered_targets) / len(active_targets) * 100.0) if active_targets else 0.0

    # Định mức chuyên gia SOC Tier-1 phân tích thủ công 1 sự kiện Modbus thô + tra STIX + ẩn danh IP: 600 giây (10 phút)
    manual_sec = total_events * 600.0
    time_saved_pct = ((manual_sec - elapsed_sec) / manual_sec * 100.0) if manual_sec > 0 else 0.0
    ms_per_event = (elapsed_sec * 1000.0 / total_events) if total_events > 0 else 0.0
    events_per_sec = (total_events / elapsed_sec) if elapsed_sec > 0 else 0.0

    per_tech_summary = {}
    for t, st in per_tech.items():
        t_rec = (st["correct"] / st["total"] * 100.0) if st["total"] > 0 else 0.0
        t_prec = (st["correct"] / st["predicted"] * 100.0) if st["predicted"] > 0 else 0.0
        per_tech_summary[t] = {
            "total": st["total"],
            "correct": st["correct"],
            "predicted": st["predicted"],
            "recall_pct": round(t_rec, 2),
            "precision_pct": round(t_prec, 2),
        }

    return {
        "total_events": total_events,
        "total_attacks": total_attacks,
        "total_benign": total_benign,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "benign_fp": benign_fp,
        "wrong_technique_mismatch": wrong_tech_mismatch,
        "mapping_precision_pct": round(precision, 2),
        "mapping_recall_pct": round(recall, 2),
        "f1_score": round(f1, 4),
        "false_alert_rate_pct": round(false_alert_rate, 2),
        "technique_coverage_pct": round(coverage, 2),
        "covered_techniques": covered_targets,
        "elapsed_sec": round(elapsed_sec, 5),
        "ms_per_event": round(ms_per_event, 5),
        "events_per_sec": round(events_per_sec, 1),
        "manual_analyst_hours": round(manual_sec / 3600.0, 2),
        "analyst_time_saved_pct": round(time_saved_pct, 6),
        "per_technique": per_tech_summary,
    }


def evaluate_baselines(base_dir: str = None, num_runs: int = 3) -> dict:
    if base_dir is None:
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    train_events = load_jsonl(os.path.join(base_dir, "data", "processed", "train.jsonl"))
    test_events = load_jsonl(os.path.join(base_dir, "data", "processed", "test.jsonl"))

    models = [
        FunctionCodeRuleMapper(),
        NaiveWriteSIEMMapper(),
        StatisticalZScoreMapper(),
    ]

    output = {"num_runs": num_runs, "test_size": len(test_events), "baselines": {}}

    for model in models:
        model.fit(train_events)
        run_times = []
        last_metrics = None
        for _ in range(num_runs):
            t0 = time.perf_counter()
            preds = [model.map_event(ev) for ev in test_events]
            dt = time.perf_counter() - t0
            run_times.append(dt)
            last_metrics = compute_mapping_metrics(preds, test_events, dt)

        mean_t = statistics.mean(run_times)
        std_t = statistics.stdev(run_times) if len(run_times) > 1 else 0.0
        final_m = compute_mapping_metrics(preds, test_events, mean_t)
        final_m["run_times_sec"] = [round(x, 5) for x in run_times]
        final_m["mean_time_sec"] = round(mean_t, 5)
        final_m["std_time_sec"] = round(std_t, 5)
        output["baselines"][model.name] = final_m

    res_path = os.path.join(base_dir, "results", "baseline_evaluation.json")
    os.makedirs(os.path.dirname(res_path), exist_ok=True)
    with open(res_path, "w", encoding="utf-8") as f:
        json.dump(output, f, ensure_ascii=False, indent=2)
    return output


if __name__ == "__main__":
    res = evaluate_baselines()
    for k, v in res["baselines"].items():
        print(
            f"[{k}] Prec={v['mapping_precision_pct']:.2f}% | Rec={v['mapping_recall_pct']:.2f}% | "
            f"F1={v['f1_score']:.4f} | Cov={v['technique_coverage_pct']:.1f}% | FAR={v['false_alert_rate_pct']:.2f}%"
        )
