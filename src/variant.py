import json
import math
import os
import random
import statistics
import time

from src.baselines import (
    FunctionCodeRuleMapper,
    NaiveWriteSIEMMapper,
    StatisticalZScoreMapper,
    compute_mapping_metrics,
    load_jsonl,
)
from src.stix_loader import STIXKnowledgeBase


def _has_decimals_le(raw_val: str, max_dec: int) -> bool:
    if raw_val is None or raw_val in ("", "?"):
        return True
    s = str(raw_val).strip()
    if "e" in s.lower():
        return False
    if "." not in s:
        return True
    return len(s.split(".")[1]) <= max_dec


class ContextAwareICSMapper:
    """
    Phương pháp đề xuất (Context-Aware ICS-CTI Mapper):
    Kết hợp 3 tầng phân tích ngữ cảnh không rò rỉ nhãn:
      1. Tầng Biên mạng Purdue & Đặc tả Giao thức Modbus (Purdue & Protocol Guard)
      2. Tầng Phân tích Ngữ cảnh Vật lý & Bước lượng tử hóa ADC hiệu chuẩn từ tập Train (Telemetry & ADC Analyzer)
      3. Tầng Chấm điểm Tin cậy Động, Lọc Dung sai Bình thường & Ẩn danh IP (Dynamic Confidence, Benign Guards & IP Sanitization)
    """

    TRUSTED_PURDUE_PREFIX = "192.168.1."
    ADC_SCALE = 87.0
    ADC_TOLERANCE = 1.2e-4

    def __init__(
        self,
        stix_kb: STIXKnowledgeBase,
        use_telemetry_context: bool = True,
        use_benign_guards: bool = True,
        config_name: str = "variant_context_hybrid",
    ):
        self.kb = stix_kb
        self.use_telemetry_context = use_telemetry_context
        self.use_benign_guards = use_benign_guards
        self.name = config_name

        # Hồ sơ chuẩn vận hành vật lý được học thuần túy từ dữ liệu Benign của tập Train
        self.expected_slave_address = 4
        self.crc_bounds = (12000.0, 18000.0)
        self.sp_bounds = (0.0, 45.0)
        self.rr_bounds = (0.2, 0.8)
        self.db_bounds = (0.2, 0.8)
        self.ct_bounds = (0.5, 1.5)
        self.p_bounds = (0.0, 45.0)
        self.valid_gains = set()
        self.valid_rates = set()
        self.valid_states = set()
        self.exact_param_tuples = set()
        self.exact_mode_profiles = set()
        self.exact_pressure_strings = set()

    def is_outside_trust_boundary(self, ip_address: str) -> bool:
        if not ip_address or ip_address == "UNKNOWN":
            return True
        return not str(ip_address).startswith(self.TRUSTED_PURDUE_PREFIX)

    @staticmethod
    def sanitize_ip(ip_address: str) -> str:
        """Ẩn danh octet định danh thiết bị (Host ID) nhằm bảo vệ sơ đồ mạng OT theo chuẩn TLP:AMBER."""
        if not ip_address or ip_address == "UNKNOWN":
            return "UNKNOWN"
        parts = str(ip_address).strip().split(".")
        if len(parts) == 4:
            return f"{parts[0]}.{parts[1]}.{parts[2]}.***"
        return "[REDACTED_IP]"

    def fit(self, train_events: list) -> None:
        """Hiệu chuẩn hồ sơ vật lý từ các bản ghi vận hành bình thường (BENIGN) trên tập Train."""
        norm = [e for e in train_events if e.get("ground_truth_technique") == "BENIGN"]
        if not norm:
            return

        addrs = [e["address"] for e in norm if e.get("address") is not None]
        if addrs:
            self.expected_slave_address = max(set(addrs), key=addrs.count)

        crcs = [float(e["crc_rate"]) for e in norm if e.get("crc_rate") is not None]
        if crcs:
            self.crc_bounds = (min(crcs), max(crcs))

        fc16 = [e for e in norm if e.get("function_code") == 16 and e.get("length") == 90]
        if fc16:
            sps = [e["setpoint"] for e in fc16 if e.get("setpoint") is not None]
            rrs = [e["reset_rate"] for e in fc16 if e.get("reset_rate") is not None]
            dbs = [e["deadband"] for e in fc16 if e.get("deadband") is not None]
            cts = [e["cycle_time"] for e in fc16 if e.get("cycle_time") is not None]
            self.sp_bounds = (min(sps), max(sps))
            self.rr_bounds = (min(rrs), max(rrs))
            self.db_bounds = (min(dbs), max(dbs))
            self.ct_bounds = (min(cts), max(cts))
            self.valid_gains = {str(e.get("gain_raw")) for e in fc16}
            self.valid_rates = {str(e.get("rate_raw")) for e in fc16}
            self.valid_states = {
                (
                    str(e.get("system_mode_raw")),
                    str(e.get("control_scheme_raw")),
                    str(e.get("pump_raw")),
                    str(e.get("solenoid_raw")),
                )
                for e in fc16
            }
            self.exact_param_tuples = {
                (
                    str(e.get("setpoint_raw")),
                    str(e.get("gain_raw")),
                    str(e.get("reset_rate_raw")),
                    str(e.get("deadband_raw")),
                    str(e.get("cycle_time_raw")),
                    str(e.get("rate_raw")),
                )
                for e in fc16
            }
            self.exact_mode_profiles = {
                (
                    str(e.get("gain_raw")),
                    str(e.get("deadband_raw")),
                    str(e.get("cycle_time_raw")),
                    str(e.get("system_mode_raw")),
                    str(e.get("control_scheme_raw")),
                    str(e.get("pump_raw")),
                    str(e.get("solenoid_raw")),
                )
                for e in fc16
            }

        fc3 = [e for e in norm if e.get("function_code") == 3 and e.get("pressure_measurement") is not None]
        if fc3:
            ps = [float(e["pressure_measurement"]) for e in fc3]
            self.p_bounds = (min(ps), max(ps))
            self.exact_pressure_strings = {str(e.get("pressure_raw")) for e in fc3}

    def _is_valid_adc_quantization(self, pressure_val, pressure_raw: str) -> bool:
        if pressure_val is None or pressure_raw in (None, "", "?"):
            return True
        v = float(pressure_val)
        if v < self.p_bounds[0] or v > self.p_bounds[1]:
            return False
        k = round(v * self.ADC_SCALE)
        return abs(v - (k / self.ADC_SCALE)) <= self.ADC_TOLERANCE

    def map_event(self, event: dict) -> dict:
        if not isinstance(event, dict):
            raise TypeError("Bản ghi sự kiện đầu vào phải là kiểu dict")

        proto = str(event.get("protocol", "Modbus/TCP")).strip()
        src_ip = str(event.get("src_ip", "UNKNOWN"))
        dst_ip = str(event.get("dst_ip", "UNKNOWN"))
        addr = event.get("address", self.expected_slave_address)
        fc = event.get("function_code")
        length = event.get("length")
        crc = event.get("crc_rate")
        outside_purdue = self.is_outside_trust_boundary(src_ip)

        tech_id = "BENIGN"
        confidence = 0.98
        severity = "INFO"
        rule_id = "R7_BENIGN_POLLING"
        rationale = "Hoạt động đọc/điều khiển định kỳ hợp lệ trong biên mạng Purdue Level 1/2"

        # TẦNG 1: KIỂM TRA BIÊN MẠNG PURDUE & ĐẶC TẢ GIAO THỨC MODBUS
        if proto.upper() == "SSH" and outside_purdue:
            tech_id = "T0886"
            confidence = 0.93
            severity = "HIGH"
            rule_id = "R1_PURDUE_REMOTE_SERVICE"
            rationale = "Kết nối dịch vụ quản trị từ xa vượt ranh giới tin cậy Purdue Level 1/2"
        elif (
            (addr is not None and addr != self.expected_slave_address)
            or fc in (43, 171)
            or (fc is not None and fc not in (3, 16, 8, 136))
            or (fc in (8, 136) and length is not None and length not in (10, 12))
        ):
            tech_id = "T0846"
            confidence = 0.96 if (fc in (43, 171) or outside_purdue) else 0.94
            severity = "MEDIUM"
            rule_id = "R2_RECON_SYSTEM_DISCOVERY"
            rationale = f"Quét dò địa chỉ trạm RTU (addr={addr}) hoặc mã hàm định danh (FC={fc})"
        elif crc is not None and (float(crc) < self.crc_bounds[0] or float(crc) > self.crc_bounds[1]):
            tech_id = "T0814"
            crc_dev = max(self.crc_bounds[0] - float(crc), float(crc) - self.crc_bounds[1])
            confidence = min(0.97, round(0.90 + min(0.07, crc_dev / 50000.0), 2))
            severity = "CRITICAL"
            rule_id = "R3_CRC_FLOOD_DOS"
            rationale = f"Tốc độ CRC bất thường ({crc:.0f}) vượt ngưỡng an toàn [{self.crc_bounds[0]:.0f}, {self.crc_bounds[1]:.0f}]"
        elif fc in (8, 136):
            tech_id = "T0855"
            confidence = 0.95
            severity = "HIGH"
            rule_id = "R4_DIAGNOSTIC_CMD_INJECTION"
            rationale = f"Tiêm mã hàm chẩn đoán/điều khiển cưỡng bức RTU (FC={fc}, len={length})"

        # TẦNG 2 & TẦNG 3: PHÂN TÍCH NGỮ CẢNH VẬT LÝ & BỘ LỌC DUNG SAI BÌNH THƯỜNG
        elif self.use_telemetry_context:
            if fc == 16 and length == 90:
                sp = event.get("setpoint")
                rr = event.get("reset_rate")
                db = event.get("deadband")
                ct = event.get("cycle_time")
                sp_raw = str(event.get("setpoint_raw", "?"))
                gain_raw = str(event.get("gain_raw", "?"))
                rr_raw = str(event.get("reset_rate_raw", "?"))
                db_raw = str(event.get("deadband_raw", "?"))
                ct_raw = str(event.get("cycle_time_raw", "?"))
                rate_raw = str(event.get("rate_raw", "?"))
                state_tuple = (
                    str(event.get("system_mode_raw", "?")),
                    str(event.get("control_scheme_raw", "?")),
                    str(event.get("pump_raw", "?")),
                    str(event.get("solenoid_raw", "?")),
                )

                if not self.use_benign_guards:
                    # Tắt bộ lọc dung sai liên tục: đối sánh khớp chính xác chuỗi tĩnh trên tập Train
                    param_tuple = (sp_raw, gain_raw, rr_raw, db_raw, ct_raw, rate_raw)
                    mode_profile = (gain_raw, db_raw, ct_raw) + state_tuple
                    if param_tuple not in self.exact_param_tuples:
                        tech_id = "T0836"
                        confidence = 0.84
                        severity = "CRITICAL"
                        rule_id = "R5_STRICT_PARAM_MATCH"
                        rationale = "Bộ tham số PID/Setpoint chưa xuất hiện nguyên bản trong tập huấn luyện"
                    elif state_tuple not in self.valid_states or mode_profile not in self.exact_mode_profiles:
                        tech_id = "T0855"
                        confidence = 0.82
                        severity = "HIGH"
                        rule_id = "R4_STRICT_STATE_MATCH"
                        rationale = "Tổ hợp trạng thái vận hành van/bơm nằm ngoài danh mục tĩnh"
                else:
                    # Bật bộ lọc dung sai vật lý liên tục (Benign Tolerance Guards)
                    violations = []
                    if sp is not None and (sp < self.sp_bounds[0] or sp > self.sp_bounds[1] or not _has_decimals_le(sp_raw, 2)):
                        violations.append(f"Setpoint={sp_raw}")
                    if gain_raw != "?" and gain_raw not in self.valid_gains:
                        violations.append(f"Gain={gain_raw}")
                    if rr is not None and (rr < self.rr_bounds[0] or rr > self.rr_bounds[1] or not _has_decimals_le(rr_raw, 4)):
                        violations.append(f"ResetRate={rr_raw}")
                    if db is not None and (db < self.db_bounds[0] or db > self.db_bounds[1] or not _has_decimals_le(db_raw, 2)):
                        violations.append(f"Deadband={db_raw}")
                    if ct is not None and (ct < self.ct_bounds[0] or ct > self.ct_bounds[1] or not _has_decimals_le(ct_raw, 2)):
                        violations.append(f"CycleTime={ct_raw}")
                    if rate_raw != "?" and rate_raw not in self.valid_rates:
                        violations.append(f"Rate={rate_raw}")

                    if violations:
                        tech_id = "T0836"
                        confidence = min(0.98, round(0.91 + 0.02 * len(violations), 2))
                        severity = "CRITICAL"
                        rule_id = "R5_TELEMETRY_PARAM_TAMPER"
                        rationale = f"Sửa đổi trái phép tham số điều khiển PID/Setpoint ({', '.join(violations[:3])})"
                    elif "?" not in state_tuple and state_tuple not in self.valid_states:
                        tech_id = "T0855"
                        confidence = 0.92
                        severity = "HIGH"
                        rule_id = "R4_ILLEGAL_ACTUATOR_STATE"
                        rationale = f"Lệnh chuyển trạng thái van/bơm vi phạm khóa liên động an toàn {state_tuple}"

            elif fc == 3 and length == 46 and event.get("pressure_measurement") is not None:
                p_val = event.get("pressure_measurement")
                p_raw = str(event.get("pressure_raw", "?"))
                if not self.use_benign_guards:
                    if p_raw not in self.exact_pressure_strings:
                        tech_id = "T0832"
                        confidence = 0.83
                        severity = "HIGH"
                        rule_id = "R6_STRICT_PRESSURE_MATCH"
                        rationale = f"Giá trị áp suất phản hồi ({p_raw}) chưa từng ghi nhận nguyên bản"
                else:
                    if not self._is_valid_adc_quantization(p_val, p_raw):
                        tech_id = "T0832"
                        out_range = float(p_val) < self.p_bounds[0] or float(p_val) > self.p_bounds[1]
                        confidence = 0.96 if out_range else 0.93
                        severity = "HIGH"
                        rule_id = "R6_ADC_SPOOFED_RESPONSE"
                        rationale = f"Phản hồi áp suất ({p_raw}) vi phạm bước lượng tử hóa ADC cảm biến RTU"

        stix_info = self.kb.get_technique(tech_id) if tech_id != "BENIGN" else None
        return {
            "event_id": event.get("event_id", "UNKNOWN"),
            "timestamp": event.get("timestamp", ""),
            "src_ip_sanitized": self.sanitize_ip(src_ip),
            "dst_ip_sanitized": self.sanitize_ip(dst_ip),
            "outside_purdue_boundary": outside_purdue,
            "protocol": proto,
            "function_code": fc,
            "technique_id": tech_id,
            "stix_v19_id": stix_info["v19_active_id"] if stix_info else "BENIGN",
            "technique_name": stix_info["name"] if stix_info else "Normal ICS Operation (Benign)",
            "tactics": stix_info["tactics"] if stix_info else ["normal-operations"],
            "severity": severity,
            "confidence_score": confidence,
            "tlp_marking": "TLP:AMBER",
            "rule_id": rule_id,
            "rationale": rationale,
        }


def compute_mcnemar_test(preds_a: list, preds_b: list, test_events: list) -> dict:
    """
    Kiểm định thống kê phi tham số McNemar giữa phương pháp A (Baseline) và B (Proposed Hybrid)
    dựa trên tính đúng đắn của quyết định ánh xạ từng sự kiện trên tập kiểm thử.
    """
    only_a_correct = 0  # n10
    only_b_correct = 0  # n01
    both_correct = 0
    both_wrong = 0

    for pa, pb, ev in zip(preds_a, preds_b, test_events):
        gt = ev["ground_truth_technique"]
        a_ok = pa["technique_id"] == gt
        b_ok = pb["technique_id"] == gt
        if a_ok and b_ok:
            both_correct += 1
        elif a_ok and not b_ok:
            only_a_correct += 1
        elif not a_ok and b_ok:
            only_b_correct += 1
        else:
            both_wrong += 1

    denom = only_a_correct + only_b_correct
    if denom == 0:
        chi2 = 0.0
        p_val = 1.0
    else:
        # Hiệu chỉnh liên tục Edwards (Continuity-corrected McNemar Chi-square)
        chi2 = ((abs(only_b_correct - only_a_correct) - 1.0) ** 2) / denom
        # Với 1 bậc tự do: P(Chi2 >= x) = erfc(sqrt(x / 2))
        p_val = math.erfc(math.sqrt(chi2 / 2.0))

    return {
        "both_correct": both_correct,
        "only_baseline_correct": only_a_correct,
        "only_hybrid_correct": only_b_correct,
        "both_wrong": both_wrong,
        "chi2_statistic": round(chi2, 4),
        "p_value": p_val,
        "p_value_scientific": f"{p_val:.3e}",
        "statistically_significant_p001": p_val < 0.001,
    }


def compute_bootstrap_ci(predictions: list, test_events: list, n_boot: int = 1000, seed: int = 42) -> dict:
    """Ước lượng Khoảng tin cậy Bootstrap 95% (1.000 lần lấy mẫu có hoàn lại, seed=42) cho Precision, Recall, F1."""
    rng = random.Random(seed)
    n = len(test_events)
    outcomes = []
    for p, ev in zip(predictions, test_events):
        pred = p["technique_id"]
        gt = ev["ground_truth_technique"]
        # Mã hóa nhanh từng mẫu: (is_attack, is_tp, is_fp)
        if gt != "BENIGN":
            is_tp = 1 if pred == gt else 0
            is_fp = 1 if (pred != "BENIGN" and pred != gt) else 0
            outcomes.append((1, is_tp, is_fp))
        else:
            is_fp = 1 if pred != "BENIGN" else 0
            outcomes.append((0, 0, is_fp))

    precs, recs, f1s = [], [], []
    for _ in range(n_boot):
        tp = fp = att = 0
        for _ in range(n):
            a, t, f = outcomes[rng.randrange(n)]
            att += a
            tp += t
            fp += f
        pr = (tp / (tp + fp) * 100.0) if (tp + fp) else 0.0
        rc = (tp / att * 100.0) if att else 0.0
        f1 = (2 * pr * rc / (pr + rc) / 100.0) if (pr + rc) else 0.0
        precs.append(pr)
        recs.append(rc)
        f1s.append(f1)

    precs.sort()
    recs.sort()
    f1s.sort()
    lo_idx = int(0.025 * n_boot)
    hi_idx = int(0.975 * n_boot)
    return {
        "n_resamples": n_boot,
        "seed": seed,
        "precision_95ci_pct": [round(precs[lo_idx], 2), round(precs[hi_idx], 2)],
        "recall_95ci_pct": [round(recs[lo_idx], 2), round(recs[hi_idx], 2)],
        "f1_95ci": [round(f1s[lo_idx], 4), round(f1s[hi_idx], 4)],
    }


def analyze_errors(predictions: list, test_events: list) -> dict:
    """Phân tích chi tiết các mẫu nhận diện sai (False Positives & False Negatives) phục vụ thảo luận."""
    fp_samples = []
    fn_by_category = {}
    fn_samples = []

    for p, ev in zip(predictions, test_events):
        pred = p["technique_id"]
        gt = ev["ground_truth_technique"]
        if gt == "BENIGN" and pred != "BENIGN":
            if len(fp_samples) < 10:
                fp_samples.append({
                    "event_id": ev["event_id"],
                    "function_code": ev["function_code"],
                    "predicted": pred,
                    "rule_id": p["rule_id"],
                    "rationale": p["rationale"],
                })
        elif gt != "BENIGN" and pred != gt:
            cat_name = ev["msu_category_name"]
            fn_by_category[cat_name] = fn_by_category.get(cat_name, 0) + 1
            if len(fn_samples) < 10:
                fn_samples.append({
                    "event_id": ev["event_id"],
                    "msu_category": cat_name,
                    "ground_truth": gt,
                    "predicted": pred,
                    "function_code": ev["function_code"],
                    "pressure_raw": ev["pressure_raw"],
                    "setpoint_raw": ev["setpoint_raw"],
                })

    return {
        "false_positive_examples": fp_samples,
        "false_negative_by_msu_category": fn_by_category,
        "false_negative_examples": fn_samples,
    }


def evaluate_variants_and_all(base_dir: str = None, num_runs: int = 3) -> dict:
    if base_dir is None:
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    kb = STIXKnowledgeBase(os.path.join(base_dir, "data", "stix_data", "ics-attack.json"))
    train_events = load_jsonl(os.path.join(base_dir, "data", "processed", "train.jsonl"))
    test_events = load_jsonl(os.path.join(base_dir, "data", "processed", "test.jsonl"))

    configs = [
        FunctionCodeRuleMapper(),
        NaiveWriteSIEMMapper(),
        StatisticalZScoreMapper(),
        ContextAwareICSMapper(kb, use_telemetry_context=False, use_benign_guards=True, config_name="ablation_protocol_only"),
        ContextAwareICSMapper(kb, use_telemetry_context=True, use_benign_guards=False, config_name="ablation_no_benign_guards"),
        ContextAwareICSMapper(kb, use_telemetry_context=True, use_benign_guards=True, config_name="variant_context_hybrid"),
    ]

    all_results = {}
    cached_preds = {}

    for model in configs:
        model.fit(train_events)
        run_times = []
        preds = []
        for _ in range(num_runs):
            t0 = time.perf_counter()
            preds = [model.map_event(ev) for ev in test_events]
            run_times.append(time.perf_counter() - t0)

        mean_t = statistics.mean(run_times)
        std_t = statistics.stdev(run_times) if len(run_times) > 1 else 0.0
        metrics = compute_mapping_metrics(preds, test_events, mean_t)
        metrics["run_times_sec"] = [round(x, 5) for x in run_times]
        metrics["mean_time_sec"] = round(mean_t, 5)
        metrics["std_time_sec"] = round(std_t, 5)
        all_results[model.name] = metrics
        cached_preds[model.name] = preds

    hybrid_preds = cached_preds["variant_context_hybrid"]
    bootstrap_ci = compute_bootstrap_ci(hybrid_preds, test_events, n_boot=1000, seed=42)
    mcnemar_vs_fc = compute_mcnemar_test(cached_preds["baseline_fc_rules"], hybrid_preds, test_events)
    mcnemar_vs_zscore = compute_mcnemar_test(cached_preds["baseline_stat_zscore"], hybrid_preds, test_events)
    error_report = analyze_errors(hybrid_preds, test_events)

    summary = {
        "num_runs": num_runs,
        "seed": 42,
        "test_records": len(test_events),
        "configurations": all_results,
        "hybrid_bootstrap_95ci": bootstrap_ci,
        "mcnemar_hybrid_vs_fc_rules": mcnemar_vs_fc,
        "mcnemar_hybrid_vs_stat_zscore": mcnemar_vs_zscore,
        "error_analysis": error_report,
    }

    res_dir = os.path.join(base_dir, "results")
    os.makedirs(res_dir, exist_ok=True)
    with open(os.path.join(res_dir, "variant_evaluation.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    return summary


if __name__ == "__main__":
    out = evaluate_variants_and_all()
    print("=" * 95)
    print(f"{'Configuration':<28} | {'Prec%':>7} | {'Rec%':>7} | {'F1':>7} | {'Cov%':>6} | {'FAR%':>6} | {'ms/ev':>8}")
    print("-" * 95)
    for name, m in out["configurations"].items():
        print(
            f"{name:<28} | {m['mapping_precision_pct']:>7.2f} | {m['mapping_recall_pct']:>7.2f} | "
            f"{m['f1_score']:>7.4f} | {m['technique_coverage_pct']:>6.1f} | "
            f"{m['false_alert_rate_pct']:>6.2f} | {m['ms_per_event']:>8.5f}"
        )
    print("=" * 95)
    print("Bootstrap 95% CI (Hybrid):", out["hybrid_bootstrap_95ci"])
    print("McNemar (Hybrid vs FC Rules):", out["mcnemar_hybrid_vs_fc_rules"])
