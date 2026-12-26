import io
import json
import logging
import os
import re
import statistics
import time
from collections import Counter
from datetime import datetime, timezone

from src.baselines import load_jsonl
from src.stix_loader import STIXKnowledgeBase
from src.variant import ContextAwareICSMapper

IPV4_REGEX = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")

KILL_CHAIN_ORDER = {
    "initial-access": 1,
    "discovery": 2,
    "collection": 3,
    "lateral-movement": 4,
    "execution": 5,
    "evasion": 6,
    "impair-process-control": 7,
    "inhibit-response-function": 8,
    "impact": 9,
}


def build_incident_timeline(mapped_events: list) -> dict:
    """
    Dựng dòng thời gian sự cố (Incident Kill-Chain Timeline) từ danh sách các sự kiện đã ánh xạ,
    gom nhóm các cảnh báo tấn công theo giai đoạn chiến thuật MITRE ATT&CK for ICS.
    """
    alerts = [e for e in mapped_events if e.get("technique_id") != "BENIGN"]
    alerts_sorted = sorted(alerts, key=lambda x: (x.get("timestamp", ""), x.get("event_id", "")))

    by_tech = {}
    tactic_counts = Counter()
    for al in alerts_sorted:
        tid = al["technique_id"]
        for tac in al.get("tactics", []):
            tactic_counts[tac] += 1
        entry = by_tech.setdefault(
            tid,
            {
                "technique_id": tid,
                "stix_v19_id": al.get("stix_v19_id", tid),
                "technique_name": al.get("technique_name", ""),
                "tactics": al.get("tactics", []),
                "severity": al.get("severity", "HIGH"),
                "alert_count": 0,
                "first_seen": al.get("timestamp", ""),
                "last_seen": al.get("timestamp", ""),
                "max_confidence": 0.0,
                "mean_confidence": 0.0,
                "sample_sources_sanitized": set(),
                "sample_rationale": al.get("rationale", ""),
            },
        )
        entry["alert_count"] += 1
        ts = al.get("timestamp", "")
        if ts and (not entry["first_seen"] or ts < entry["first_seen"]):
            entry["first_seen"] = ts
        if ts and ts > entry["last_seen"]:
            entry["last_seen"] = ts
        conf = float(al.get("confidence_score", 0.0))
        entry["max_confidence"] = max(entry["max_confidence"], conf)
        entry["mean_confidence"] += conf
        entry["sample_sources_sanitized"].add(al.get("src_ip_sanitized", "UNKNOWN"))

    stages = []
    for tid, st in by_tech.items():
        st["mean_confidence"] = round(st["mean_confidence"] / st["alert_count"], 4)
        st["sample_sources_sanitized"] = sorted(st["sample_sources_sanitized"])
        min_order = min((KILL_CHAIN_ORDER.get(t, 99) for t in st["tactics"]), default=99)
        st["kill_chain_stage_order"] = min_order
        stages.append(st)

    stages.sort(key=lambda x: (x["kill_chain_stage_order"], x["first_seen"]))

    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "tlp_marking": "TLP:AMBER",
        "total_events_analyzed": len(mapped_events),
        "total_attack_alerts": len(alerts_sorted),
        "total_benign_events": len(mapped_events) - len(alerts_sorted),
        "distinct_techniques_detected": len(stages),
        "tactic_breakdown": dict(tactic_counts),
        "kill_chain_stages": stages,
    }


def export_navigator_layer(timeline: dict, output_path: str) -> dict:
    """Xuất tệp cấu hình trực quan hóa chuẩn MITRE ATT&CK Navigator Layer v4.5 (domain: ics-attack)."""
    color_map = {
        "MEDIUM": "#ffca28",
        "HIGH": "#fb8c00",
        "CRITICAL": "#e53935",
    }
    techniques_payload = []
    for st in timeline.get("kill_chain_stages", []):
        score = int(round(st["mean_confidence"] * 100))
        color = color_map.get(st["severity"], "#f44336")
        comment = (
            f"Alerts: {st['alert_count']} | Mean Confidence: {score}% | "
            f"First: {st['first_seen']} | {st['sample_rationale']}"
        )
        # Ghi nhận cả mã STIX v19.2 active và mã ICS truyền thống để tương thích mọi phiên bản Navigator
        ids_to_emit = {st["technique_id"], st.get("stix_v19_id", st["technique_id"])}
        for emit_id in sorted(ids_to_emit):
            techniques_payload.append({
                "techniqueID": emit_id,
                "score": score,
                "color": color,
                "comment": comment,
                "enabled": True,
            })

    layer = {
        "name": "ICS-CTI Mapper Automated Incident Layer (DT052)",
        "versions": {"attack": "19", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "ics-attack",
        "description": "Lớp trực quan hóa kỹ thuật tấn công ICS được sinh tự động bởi hệ thống ICS-CTI Mapper (TLP:AMBER)",
        "techniques": techniques_payload,
        "gradient": {
            "colors": ["#fff8e1", "#fb8c00", "#b71c1c"],
            "minValue": 0,
            "maxValue": 100,
        },
    }
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(layer, f, ensure_ascii=False, indent=2)
    return layer


class SanitizingCTIFilter(logging.Filter):
    """
    Bộ lọc Python Logging tự động ẩn danh mọi địa chỉ IPv4 xuất hiện trong thông điệp log
    và nhúng siêu dữ liệu tình báo MITRE ATT&CK trước khi xuất bản ghi ra tệp hoặc hệ thống chia sẻ CTI.
    """

    def __init__(self, mapper: ContextAwareICSMapper = None):
        super().__init__()
        self.mapper = mapper

    @staticmethod
    def mask_ipv4_in_text(text: str) -> tuple:
        count = 0

        def _repl(match):
            nonlocal count
            count += 1
            return f"{match.group(1)}.{match.group(2)}.{match.group(3)}.***"

        masked = IPV4_REGEX.sub(_repl, str(text))
        return masked, count

    def filter(self, record: logging.LogRecord) -> bool:
        raw_msg = record.getMessage()
        masked_msg, ip_masked_count = self.mask_ipv4_in_text(raw_msg)
        record.msg = masked_msg
        record.args = ()
        record.ips_sanitized = ip_masked_count

        ics_event = getattr(record, "ics_event", None)
        if ics_event is not None and self.mapper is not None:
            cti = self.mapper.map_event(ics_event)
            record.cti_fields = {
                "event_id": cti["event_id"],
                "technique_id": cti["technique_id"],
                "stix_v19_id": cti["stix_v19_id"],
                "technique_name": cti["technique_name"],
                "tactics": cti["tactics"],
                "confidence_score": cti["confidence_score"],
                "severity": cti["severity"],
                "src_ip_sanitized": cti["src_ip_sanitized"],
                "tlp_marking": cti["tlp_marking"],
                "rule_id": cti["rule_id"],
            }
        else:
            record.cti_fields = getattr(record, "cti_fields", {"tlp_marking": "TLP:AMBER"})
        return True


class STIXStructuredFormatter(logging.Formatter):
    """Định dạng bản ghi log thành JSON Lines (JSONL) chuẩn hóa phục vụ lưu trữ và chia sẻ CTI."""

    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "ips_sanitized": getattr(record, "ips_sanitized", 0),
            "cti": getattr(record, "cti_fields", {}),
        }
        return json.dumps(payload, ensure_ascii=False)


def measure_pipeline_overhead(base_dir: str = None, sample_size: int = 2000, num_runs: int = 3) -> dict:
    """
    Đo chi phí thời gian xử lý phát sinh (Overhead) trên 2.000 bản ghi log qua 3 cấu hình (mỗi cấu hình chạy 3 lần):
      1. plain_logging: Ghi log văn bản chuẩn Python không ánh xạ CTI
      2. structured_json_only: Ghi log JSON có cấu trúc không ánh xạ CTI
      3. structured_cti_mapping_sanitized: Ghi log JSON tích hợp ánh xạ MITRE ATT&CK + ẩn danh IP
    """
    if base_dir is None:
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    kb = STIXKnowledgeBase(os.path.join(base_dir, "data", "stix_data", "ics-attack.json"))
    train_events = load_jsonl(os.path.join(base_dir, "data", "processed", "train.jsonl"))
    test_events = load_jsonl(os.path.join(base_dir, "data", "processed", "test.jsonl"))
    mapper = ContextAwareICSMapper(kb)
    mapper.fit(train_events)

    bench_events = test_events[:sample_size]
    raw_lines = [
        f"Modbus packet id={e['event_id']} src={e['src_ip']} dst={e['dst_ip']} fc={e['function_code']} len={e['length']} crc={e['crc_rate']}"
        for e in bench_events
    ]

    results = {}

    for mode in ("plain_logging", "structured_json_only", "structured_cti_mapping_sanitized"):
        times = []
        for run_idx in range(num_runs):
            stream = io.StringIO()
            logger = logging.getLogger(f"bench_{mode}_{run_idx}")
            logger.setLevel(logging.INFO)
            logger.handlers.clear()
            logger.filters.clear()
            logger.propagate = False

            handler = logging.StreamHandler(stream)
            if mode == "plain_logging":
                handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
            elif mode == "structured_json_only":
                handler.setFormatter(STIXStructuredFormatter())
            else:
                handler.addFilter(SanitizingCTIFilter(mapper=mapper))
                handler.setFormatter(STIXStructuredFormatter())
            logger.addHandler(handler)

            t0 = time.perf_counter()
            if mode == "structured_cti_mapping_sanitized":
                for line, ev in zip(raw_lines, bench_events):
                    logger.info(line, extra={"ics_event": ev})
            else:
                for line in raw_lines:
                    logger.info(line)
            dt = time.perf_counter() - t0
            times.append(dt)

        mean_s = statistics.mean(times)
        std_s = statistics.stdev(times) if len(times) > 1 else 0.0
        results[mode] = {
            "records": len(bench_events),
            "runs": num_runs,
            "run_times_sec": [round(t, 5) for t in times],
            "mean_time_sec": round(mean_s, 5),
            "std_time_sec": round(std_s, 5),
            "ms_per_log": round(mean_s * 1000.0 / len(bench_events), 5),
            "logs_per_sec": round(len(bench_events) / mean_s, 1),
        }

    t_without = results["structured_json_only"]["mean_time_sec"]
    t_with = results["structured_cti_mapping_sanitized"]["mean_time_sec"]
    overhead_ms_per_log = (t_with - t_without) * 1000.0 / len(bench_events)
    overhead_ratio_pct = ((t_with - t_without) / t_without * 100.0) if t_without > 0 else 0.0

    # Sinh đồng thời timeline và navigator layer trên toàn bộ tập test
    mapped_test = [mapper.map_event(e) for e in test_events]
    timeline = build_incident_timeline(mapped_test)
    res_dir = os.path.join(base_dir, "results")
    os.makedirs(res_dir, exist_ok=True)

    with open(os.path.join(res_dir, "incident_timeline.json"), "w", encoding="utf-8") as f:
        json.dump(timeline, f, ensure_ascii=False, indent=2)
    export_navigator_layer(timeline, os.path.join(res_dir, "attck_navigator_layer.json"))

    overhead_summary = {
        "sample_size": len(bench_events),
        "num_runs": num_runs,
        "modes": results,
        "cti_overhead_vs_json_ms_per_log": round(overhead_ms_per_log, 5),
        "cti_overhead_vs_json_pct": round(overhead_ratio_pct, 2),
    }
    with open(os.path.join(res_dir, "pipeline_overhead.json"), "w", encoding="utf-8") as f:
        json.dump(overhead_summary, f, ensure_ascii=False, indent=2)

    return overhead_summary


if __name__ == "__main__":
    ov = measure_pipeline_overhead()
    print(json.dumps(ov, ensure_ascii=False, indent=2))
