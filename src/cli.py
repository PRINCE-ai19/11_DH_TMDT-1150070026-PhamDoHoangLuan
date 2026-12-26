import argparse
import io
import json
import logging
import os
import sys

if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from src.baselines import load_jsonl
from src.stix_loader import STIXKnowledgeBase
from src.timeline_logger import (
    STIXStructuredFormatter,
    SanitizingCTIFilter,
    build_incident_timeline,
    export_navigator_layer,
)
from src.variant import ContextAwareICSMapper, evaluate_variants_and_all


def _init_trained_mapper():
    kb = STIXKnowledgeBase(os.path.join(BASE_DIR, "data", "stix_data", "ics-attack.json"))
    train_path = os.path.join(BASE_DIR, "data", "processed", "train.jsonl")
    train_events = load_jsonl(train_path)
    mapper = ContextAwareICSMapper(kb)
    mapper.fit(train_events)
    return kb, mapper


def cmd_stix_info(_args):
    kb = STIXKnowledgeBase(os.path.join(BASE_DIR, "data", "stix_data", "ics-attack.json"))
    meta = kb.get_metadata_summary()
    print("=" * 84)
    print(" CƠ SỞ TRI THỨC MITRE ATT&CK FOR ICS (OASIS STIX 2.1 KNOWLEDGE BASE)")
    print("=" * 84)
    print(f" Collection       : {meta['collection_name']} (v{meta['version']})")
    print(f" Ngày cập nhật    : {meta['modified']}")
    print(f" SHA-256 Checksum : {meta['sha256']}")
    print(f" Tổng STIX Objects: {meta['total_stix_objects']:,} đối tượng")
    print(f" Kỹ thuật (Total) : {meta['total_attack_patterns']} (Active: {meta['active_techniques']} | Revoked: {meta['revoked_techniques']})")
    print(f" Chiến thuật      : {meta['total_tactics']} Tactics | Biện pháp giảm thiểu: {meta['total_mitigations']} Mitigations")
    print("=" * 84)


def cmd_demo_log(_args):
    _, mapper = _init_trained_mapper()
    test_events = load_jsonl(os.path.join(BASE_DIR, "data", "processed", "test.jsonl"))

    # Chọn 4 sự kiện tiêu biểu (1 Benign + 3 kỹ thuật tấn công khác nhau) để minh họa trước/sau xử lý
    picked = []
    seen = set()
    for ev in test_events:
        gt = ev["ground_truth_technique"]
        pred = mapper.map_event(ev)["technique_id"]
        if gt in ("BENIGN", "T0846", "T0836", "T0832", "T0814") and pred == gt and gt not in seen:
            picked.append(ev)
            seen.add(gt)
        if len(picked) == 5:
            break

    print("=" * 92)
    print(" MINH HỌA CHUYỂN ĐỔI LOG MODBUS THÔ SANG TÌNH BÁO CTI CÓ CẤU TRÚC & ẨN DANH IP (TLP:AMBER)")
    print("=" * 92)

    stream = io.StringIO()
    logger = logging.getLogger("ics.cti.gateway")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    logger.propagate = False
    handler = logging.StreamHandler(stream)
    handler.addFilter(SanitizingCTIFilter(mapper=mapper))
    handler.setFormatter(STIXStructuredFormatter())
    logger.addHandler(handler)

    print("[1] DỮ LIỆU GÓI TIN MODBUS/TCP THÔ TRƯỚC KHI XỬ LÝ (CHỨA IP NỘI BỘ CHƯA ẨN DANH):")
    for ev in picked:
        raw_msg = (
            f"RAW_MODBUS id={ev['event_id']} src={ev['src_ip']} dst={ev['dst_ip']} "
            f"addr={ev['address']} fc={ev['function_code']} len={ev['length']} "
            f"sp={ev['setpoint_raw']} p={ev['pressure_raw']} crc={ev['crc_rate']:.0f}"
        )
        print("  ", raw_msg)
        logger.info(raw_msg, extra={"ics_event": ev})

    print("\n[2] BẢN GHI STRUCTURED CTI JSON SAU KHI ÁNH XẠ MITRE ATT&CK & ẨN DANH IP:")
    for line in stream.getvalue().strip().splitlines():
        print("  ", line)
    print("=" * 92)


def cmd_timeline(_args):
    _, mapper = _init_trained_mapper()
    test_events = load_jsonl(os.path.join(BASE_DIR, "data", "processed", "test.jsonl"))
    mapped = [mapper.map_event(e) for e in test_events]
    tl = build_incident_timeline(mapped)
    nav_path = os.path.join(BASE_DIR, "results", "attck_navigator_layer.json")
    export_navigator_layer(tl, nav_path)

    print("=" * 96)
    print(" BẢNG ĐIỀU KHIỂN DÒNG THỜI GIAN SỰ CỐ ICS (ANALYST KILL-CHAIN TIMELINE DASHBOARD)")
    print("=" * 96)
    print(
        f" Tổng sự kiện phân tích : {tl['total_events_analyzed']:,} | "
        f"Cảnh báo tấn công : {tl['total_attack_alerts']:,} | "
        f"Bình thường : {tl['total_benign_events']:,} | Phân loại chia sẻ : {tl['tlp_marking']}"
    )
    print("-" * 96)
    print(f" {'Giai đoạn Kill-Chain (Tactic)':<28} | {'Mã ATT&CK':<10} | {'STIX v19.2':<10} | {'Số Alert':>8} | {'Confidence':>10} | {'Mức độ':<8}")
    print("-" * 96)
    for st in tl["kill_chain_stages"]:
        tactic_str = ", ".join(st["tactics"])[:28]
        print(
            f" {tactic_str:<28} | {st['technique_id']:<10} | {st['stix_v19_id']:<10} | "
            f"{st['alert_count']:>8,} | {st['mean_confidence']*100:>9.1f}% | {st['severity']:<8}"
        )
    print("-" * 96)
    print(f" Đã xuất tệp trực quan hóa MITRE ATT&CK Navigator Layer v4.5 tại: {nav_path}")
    print("=" * 96)


def cmd_benchmark(_args):
    out = evaluate_variants_and_all(BASE_DIR, num_runs=3)
    print("=" * 98)
    print(" BẢNG ĐỐI SÁNH KẾT QUẢ THỰC NGHIỆM TRÊN TẬP TEST MSU SCADA (N = 7.511 MẪU, 3 LẦN CHẠY, SEED = 42)")
    print("=" * 98)
    print(f" {'Phương pháp / Cấu hình':<28} | {'Precision':>9} | {'Recall':>8} | {'F1-score':>8} | {'Coverage':>8} | {'FalseAlert':>10} | {'ms/event':>8}")
    print("-" * 98)
    for name, m in out["configurations"].items():
        print(
            f" {name:<28} | {m['mapping_precision_pct']:>8.2f}% | {m['mapping_recall_pct']:>7.2f}% | "
            f"{m['f1_score']:>8.4f} | {m['technique_coverage_pct']:>7.1f}% | "
            f"{m['false_alert_rate_pct']:>9.2f}% | {m['ms_per_event']:>8.5f}"
        )
    print("-" * 98)
    ci = out["hybrid_bootstrap_95ci"]
    mc = out["mcnemar_hybrid_vs_fc_rules"]
    print(
        f" Bootstrap 95% CI (Hybrid) : Precision {ci['precision_95ci_pct']}% | "
        f"Recall {ci['recall_95ci_pct']}% | F1 {ci['f1_95ci']}"
    )
    print(
        f" Kiểm định McNemar vs FC   : +Hybrid={mc['only_hybrid_correct']:,}, "
        f"+Baseline={mc['only_baseline_correct']}, Chi2={mc['chi2_statistic']}, p={mc['p_value_scientific']}"
    )
    print("=" * 98)


def build_parser():
    parser = argparse.ArgumentParser(
        prog="ics-cti-mapper",
        description="ICS-CTI Mapper: Hệ thống chuyển đổi Log công nghiệp sang Tình báo MITRE ATT&CK (STIX 2.1)",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("stix-info", help="Kiểm tra thông tin cơ sở tri thức STIX 2.1").set_defaults(func=cmd_stix_info)
    sub.add_parser("demo-log", help="Minh họa chuyển đổi log thô sang Structured CTI JSON & ẩn danh IP").set_defaults(func=cmd_demo_log)
    sub.add_parser("timeline", help="Hiển thị bảng điều khiển dòng thời gian sự cố & xuất Navigator Layer").set_defaults(func=cmd_timeline)
    sub.add_parser("benchmark", help="Chạy thực nghiệm so sánh Baseline, Hybrid và Ablation Study").set_defaults(func=cmd_benchmark)
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
