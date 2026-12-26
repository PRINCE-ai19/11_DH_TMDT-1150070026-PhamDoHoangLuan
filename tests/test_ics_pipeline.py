import io
import json
import logging
import os
import sys
import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from src.baselines import (
    FunctionCodeRuleMapper,
    NaiveWriteSIEMMapper,
    StatisticalZScoreMapper,
    compute_mapping_metrics,
    load_jsonl,
)
from src.prepare_data import map_category_to_ground_truth, normalize_raw_row
from src.stix_loader import STIXKnowledgeBase
from src.timeline_logger import (
    STIXStructuredFormatter,
    SanitizingCTIFilter,
    build_incident_timeline,
    export_navigator_layer,
)
from src.variant import ContextAwareICSMapper


@pytest.fixture(scope="module")
def stix_kb():
    return STIXKnowledgeBase(os.path.join(BASE_DIR, "data", "stix_data", "ics-attack.json"))


@pytest.fixture(scope="module")
def trained_mapper(stix_kb):
    train_path = os.path.join(BASE_DIR, "data", "processed", "train.jsonl")
    train_events = load_jsonl(train_path)
    mapper = ContextAwareICSMapper(stix_kb)
    mapper.fit(train_events)
    return mapper


# 1. KIỂM THỬ CƠ SỞ TRI THỨC STIX 2.1
def test_stix_bundle_loaded_and_checksum(stix_kb):
    meta = stix_kb.get_metadata_summary()
    assert len(meta["sha256"]) == 64
    assert meta["total_attack_patterns"] >= 100
    assert meta["total_tactics"] == 12


def test_stix_active_technique_lookup(stix_kb):
    t = stix_kb.get_technique("T0836")
    assert t is not None
    assert t["name"] == "Modify Parameter"
    assert "impair-process-control" in t["tactics"]


def test_stix_legacy_revoked_compatibility(stix_kb):
    t = stix_kb.get_technique("T0855")
    assert t is not None
    assert t["v19_active_id"] == "T1692.001"


# 2. KIỂM THỬ TIỀN XỬ LÝ & CHỐNG RÒ RỈ DỮ LIỆU
def test_zero_train_test_signature_overlap():
    train_events = load_jsonl(os.path.join(BASE_DIR, "data", "processed", "train.jsonl"))
    test_events = load_jsonl(os.path.join(BASE_DIR, "data", "processed", "test.jsonl"))
    train_sigs = {e["signature_hash"] for e in train_events}
    test_sigs = {e["signature_hash"] for e in test_events}
    assert len(train_sigs & test_sigs) == 0


def test_normalize_raw_row_no_label_leakage():
    sample = ["4", "16", "90", "99.999", "115", "0.35", "0.44", "0.9", "0", "1", "1", "0", "1", "?", "13500", "1", "1418685000", "1", "4", "11"]
    ev = normalize_raw_row(sample, "TEST_001")
    assert ev["ground_truth_technique"] == "T0836"
    assert ev["src_ip"] == "192.168.1.10"  # Không gán IP tấn công dựa vào nhãn


def test_category_mapping_completeness():
    assert map_category_to_ground_truth(0) == "BENIGN"
    assert map_category_to_ground_truth(2) == "T0832"
    assert map_category_to_ground_truth(3) == "T0855"
    assert map_category_to_ground_truth(4) == "T0836"
    assert map_category_to_ground_truth(6) == "T0814"
    assert map_category_to_ground_truth(7) == "T0846"


# 3. KIỂM THỬ CÁC QUY TẮC ÁNH XẠ CỦA CONTEXT-AWARE ICS MAPPER
def test_detect_reconnaissance_device_id(trained_mapper):
    ev = {"event_id": "E1", "src_ip": "10.0.2.45", "dst_ip": "192.168.1.54", "address": 4, "function_code": 43, "length": 14, "crc_rate": 15000.0}
    res = trained_mapper.map_event(ev)
    assert res["technique_id"] == "T0846"
    assert res["confidence_score"] >= 0.94


def test_detect_dos_crc_anomaly(trained_mapper):
    ev = {"event_id": "E2", "src_ip": "192.168.1.10", "dst_ip": "192.168.1.54", "address": 4, "function_code": 16, "length": 90, "crc_rate": 58200.0}
    res = trained_mapper.map_event(ev)
    assert res["technique_id"] == "T0814"
    assert res["severity"] == "CRITICAL"


def test_detect_modify_parameter_pid_tamper(trained_mapper):
    ev = {
        "event_id": "E3", "src_ip": "192.168.1.10", "dst_ip": "192.168.1.54",
        "address": 4, "function_code": 16, "length": 90, "crc_rate": 14500.0,
        "setpoint": 10.4, "setpoint_raw": "10.4", "gain_raw": "250",
        "reset_rate": 0.35, "reset_rate_raw": "0.35", "deadband": 2.79291, "deadband_raw": "2.79291",
        "cycle_time": 0.9, "cycle_time_raw": "0.9", "rate_raw": "0",
    }
    res = trained_mapper.map_event(ev)
    assert res["technique_id"] == "T0836"


def test_detect_unauthorized_command_diagnostic(trained_mapper):
    ev = {"event_id": "E4", "src_ip": "192.168.1.10", "dst_ip": "192.168.1.54", "address": 4, "function_code": 8, "length": 12, "crc_rate": 15200.0}
    res = trained_mapper.map_event(ev)
    assert res["technique_id"] == "T0855"
    assert res["stix_v19_id"] == "T1692.001"


def test_detect_spoofed_sensor_adc_violation(trained_mapper):
    ev = {
        "event_id": "E5", "src_ip": "192.168.1.54", "dst_ip": "192.168.1.10",
        "address": 4, "function_code": 3, "length": 46, "crc_rate": 15100.0,
        "pressure_measurement": 1.73545, "pressure_raw": "1.73545",
    }
    res = trained_mapper.map_event(ev)
    assert res["technique_id"] == "T0832"


def test_preserve_benign_normal_polling(trained_mapper):
    # Giá trị ADC chuẩn: 45 / 87 = 0.517241
    ev = {
        "event_id": "E6", "src_ip": "192.168.1.54", "dst_ip": "192.168.1.10",
        "address": 4, "function_code": 3, "length": 46, "crc_rate": 15100.0,
        "pressure_measurement": 0.517241, "pressure_raw": "0.517241",
    }
    res = trained_mapper.map_event(ev)
    assert res["technique_id"] == "BENIGN"


def test_detect_purdue_boundary_ssh_violation(trained_mapper):
    ev = {"event_id": "E7", "protocol": "SSH", "src_ip": "172.16.99.8", "dst_ip": "192.168.1.54"}
    res = trained_mapper.map_event(ev)
    assert res["technique_id"] == "T0886"
    assert res["outside_purdue_boundary"] is True


# 4. KIỂM THỬ ẨN DANH QUYỀN RIÊNG TƯ & STRUCTURED CTI LOGGING
def test_ip_sanitization_preserves_subnet_hides_host(trained_mapper):
    assert trained_mapper.sanitize_ip("192.168.1.54") == "192.168.1.***"
    assert trained_mapper.sanitize_ip("10.0.2.45") == "10.0.2.***"
    assert trained_mapper.sanitize_ip("UNKNOWN") == "UNKNOWN"


def test_structured_cti_logger_masks_ip_and_attaches_stix(trained_mapper):
    stream = io.StringIO()
    logger = logging.getLogger("pytest.cti.logger")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    logger.propagate = False
    h = logging.StreamHandler(stream)
    h.addFilter(SanitizingCTIFilter(mapper=trained_mapper))
    h.setFormatter(STIXStructuredFormatter())
    logger.addHandler(h)

    ev = {"event_id": "E99", "src_ip": "10.0.2.45", "dst_ip": "192.168.1.54", "address": 4, "function_code": 43, "length": 14, "crc_rate": 15000.0}
    logger.info("Alert from 10.0.2.45 targeting PLC 192.168.1.54", extra={"ics_event": ev})

    parsed = json.loads(stream.getvalue().strip())
    assert "10.0.2.45" not in parsed["message"]
    assert "192.168.1.54" not in parsed["message"]
    assert "10.0.2.***" in parsed["message"]
    assert parsed["ips_sanitized"] == 2
    assert parsed["cti"]["technique_id"] == "T0846"


# 5. KIỂM THỬ TIMELINE, NAVIGATOR LAYER & TRƯỜNG HỢP DỮ LIỆU LỖI (NEGATIVE TESTS)
def test_timeline_and_navigator_export(trained_mapper, tmp_path):
    events = [
        {"event_id": "T1", "timestamp": "2026-10-10T08:00:00Z", "src_ip": "10.0.2.45", "address": 2, "function_code": 43, "length": 14, "crc_rate": 15000.0},
        {"event_id": "T2", "timestamp": "2026-10-10T08:05:00Z", "src_ip": "192.168.1.10", "address": 4, "function_code": 16, "length": 90, "crc_rate": 61000.0},
    ]
    mapped = [trained_mapper.map_event(e) for e in events]
    tl = build_incident_timeline(mapped)
    assert tl["distinct_techniques_detected"] == 2
    # Discovery (T0846) phải đứng trước Inhibit Response Function (T0814) trên Kill-Chain
    assert tl["kill_chain_stages"][0]["technique_id"] == "T0846"

    nav_file = tmp_path / "layer.json"
    layer = export_navigator_layer(tl, str(nav_file))
    assert layer["domain"] == "ics-attack"
    assert os.path.exists(nav_file)


def test_negative_invalid_event_type_raises(trained_mapper):
    with pytest.raises(TypeError):
        trained_mapper.map_event(["not", "a", "dict"])


def test_negative_missing_fields_handled_gracefully(trained_mapper):
    # Gói tin rỗng hoặc thiếu hầu hết các trường vẫn không gây crash
    res = trained_mapper.map_event({"event_id": "EMPTY_01"})
    assert res["technique_id"] == "BENIGN"
    assert res["src_ip_sanitized"] == "UNKNOWN"
