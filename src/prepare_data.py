import csv
import hashlib
import json
import os
import random
from collections import Counter
from datetime import datetime, timezone

from src.stix_loader import STIXKnowledgeBase

SEED = 42
TRAIN_RATIO = 0.80

RAW_COLUMNS = [
    "address",
    "function_code",
    "length",
    "setpoint",
    "gain",
    "reset_rate",
    "deadband",
    "cycle_time",
    "rate",
    "system_mode",
    "control_scheme",
    "pump",
    "solenoid",
    "pressure_measurement",
    "crc_rate",
    "command_response",
    "epoch_time",
    "binary_result",
    "categorized_result",
    "specific_result",
]

CATEGORY_NAMES = {
    0: "Normal",
    1: "NMRI (Naive Malicious Response Injection)",
    2: "CMRI (Complex Malicious Response Injection)",
    3: "MSCI (Malicious State Command Injection)",
    4: "MPCI (Malicious Parameter Command Injection)",
    5: "MFCI (Malicious Function Code Injection)",
    6: "DoS (Denial of Service)",
    7: "Recon (Reconnaissance)",
}


def map_category_to_ground_truth(cat: int) -> str:
    """Quy đổi nhãn nhóm tấn công chuẩn MSU SCADA (0..7) sang mã kỹ thuật MITRE ATT&CK for ICS."""
    if cat == 0:
        return "BENIGN"
    if cat in (1, 2):
        return "T0832"  # Manipulation of View (NMRI, CMRI)
    if cat in (3, 5):
        return "T0855"  # Unauthorized Command Message / T1692.001
    if cat == 4:
        return "T0836"  # Modify Parameter (MPCI)
    if cat == 6:
        return "T0814"  # Denial of Service (DoS)
    if cat == 7:
        return "T0846"  # Remote System Discovery (Recon)
    return "UNKNOWN"


def _parse_optional_float(val: str):
    if val is None or val.strip() in ("", "?"):
        return None
    try:
        return float(val)
    except ValueError:
        return None


def _parse_optional_int(val: str):
    if val is None or val.strip() in ("", "?"):
        return None
    try:
        return int(val)
    except ValueError:
        return None


def compute_file_sha256(filepath: str) -> str:
    h = hashlib.sha256()
    with open(filepath, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def normalize_raw_row(row: list, event_id: str) -> dict:
    """
    Chuẩn hóa một dòng dữ liệu gói tin Modbus/TCP từ tập MSU Gas Pipeline thành bản ghi có cấu trúc.
    Tuyệt đối KHÔNG đưa nhãn ground-truth vào các trường quan sát đầu vào để ngăn rò rỉ nhãn (label leakage).
    """
    addr = int(row[0])
    fc = int(row[1])
    length = int(row[2])
    cmd_resp = int(row[15])
    epoch = int(row[16])
    bin_label = int(row[17])
    cat_label = int(row[18])
    spec_label = int(row[19])

    iso_ts = datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat()

    # Mô phỏng địa chỉ mạng Purdue Level 1/2 dựa thuần túy trên chiều gói tin (Command vs Response)
    # và địa chỉ trạm Slave (KHÔNG phụ thuộc nhãn tấn công)
    if cmd_resp == 1:
        # Gói tin lệnh từ tầng điều hành (MTU / Workstation) gửi xuống RTU hiện trường
        src_ip = "192.168.1.10" if addr == 4 else "10.0.2.45"
        dst_ip = f"192.168.1.{50 + (addr % 50)}"
    else:
        # Gói tin phản hồi đo đạc từ RTU hiện trường gửi về MTU
        src_ip = f"192.168.1.{50 + (addr % 50)}"
        dst_ip = "192.168.1.10"

    payload_sig = "|".join(row[:16])
    sig_hash = hashlib.sha256(payload_sig.encode("utf-8")).hexdigest()[:16]

    return {
        "event_id": event_id,
        "signature_hash": sig_hash,
        "timestamp": iso_ts,
        "epoch_time": epoch,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": "Modbus/TCP",
        "address": addr,
        "function_code": fc,
        "length": length,
        "setpoint": _parse_optional_float(row[3]),
        "setpoint_raw": row[3],
        "gain": _parse_optional_int(row[4]),
        "gain_raw": row[4],
        "reset_rate": _parse_optional_float(row[5]),
        "reset_rate_raw": row[5],
        "deadband": _parse_optional_float(row[6]),
        "deadband_raw": row[6],
        "cycle_time": _parse_optional_float(row[7]),
        "cycle_time_raw": row[7],
        "rate": _parse_optional_float(row[8]),
        "rate_raw": row[8],
        "system_mode": _parse_optional_int(row[9]),
        "system_mode_raw": row[9],
        "control_scheme": _parse_optional_int(row[10]),
        "control_scheme_raw": row[10],
        "pump": _parse_optional_int(row[11]),
        "pump_raw": row[11],
        "solenoid": _parse_optional_int(row[12]),
        "solenoid_raw": row[12],
        "pressure_measurement": _parse_optional_float(row[13]),
        "pressure_raw": row[13],
        "crc_rate": float(row[14]),
        "command_response": cmd_resp,
        "label_binary": bin_label,
        "msu_category": cat_label,
        "msu_category_name": CATEGORY_NAMES.get(cat_label, "Unknown"),
        "msu_specific_class": spec_label,
        "ground_truth_technique": map_category_to_ground_truth(cat_label),
    }


def prepare_dataset(base_dir: str = None) -> dict:
    if base_dir is None:
        base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    raw_csv = os.path.join(base_dir, "data", "raw_logs", "IanArffDataset.csv")
    stix_path = os.path.join(base_dir, "data", "stix_data", "ics-attack.json")
    proc_dir = os.path.join(base_dir, "data", "processed")
    res_dir = os.path.join(base_dir, "results")
    os.makedirs(proc_dir, exist_ok=True)
    os.makedirs(res_dir, exist_ok=True)

    kb = STIXKnowledgeBase(stix_path)
    stix_meta = kb.get_metadata_summary()
    raw_csv_sha = compute_file_sha256(raw_csv)

    total_raw_rows = 0
    malformed_rows = 0
    sig_to_cats = {}
    sig_to_first_row = {}
    raw_cat_counter = Counter()

    with open(raw_csv, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        for row in reader:
            if not row:
                continue
            total_raw_rows += 1
            if len(row) < 20:
                malformed_rows += 1
                continue
            try:
                int(row[0])
                int(row[1])
                int(row[2])
                float(row[14])
                int(row[15])
                int(row[16])
                int(row[17])
                cat = int(row[18])
                int(row[19])
            except ValueError:
                malformed_rows += 1
                continue

            raw_cat_counter[cat] += 1
            sig = tuple(row[:16])
            sig_to_cats.setdefault(sig, set()).add(cat)
            if sig not in sig_to_first_row:
                sig_to_first_row[sig] = row

    unique_signatures = len(sig_to_first_row)
    duplicate_rows_removed = (total_raw_rows - malformed_rows) - unique_signatures

    clean_rows = []
    ambiguous_signatures_removed = 0
    for sig, cats in sig_to_cats.items():
        if len(cats) == 1:
            clean_rows.append(sig_to_first_row[sig])
        else:
            ambiguous_signatures_removed += 1

    # Sắp xếp tất định trước khi chia tập để bảo đảm tính tái lập tuyệt đối
    clean_rows.sort(key=lambda r: tuple(r[:17]))

    normalized_all = [
        normalize_raw_row(r, f"ICS_{idx:05d}") for idx, r in enumerate(clean_rows, start=1)
    ]

    # Chia tập phân tầng (Stratified 80/20 Split) theo msu_category với SEED = 42
    rng = random.Random(SEED)
    by_cat = {}
    for item in normalized_all:
        by_cat.setdefault(item["msu_category"], []).append(item)

    train_set = []
    test_set = []
    for cat in sorted(by_cat.keys()):
        group = list(by_cat[cat])
        rng.shuffle(group)
        n_train = int(round(len(group) * TRAIN_RATIO))
        train_set.extend(group[:n_train])
        test_set.extend(group[n_train:])

    train_set.sort(key=lambda x: x["event_id"])
    test_set.sort(key=lambda x: x["event_id"])

    # Kiểm chứng chống rò rỉ dữ liệu (Zero Train-Test Signature Overlap)
    train_hashes = {x["signature_hash"] for x in train_set}
    test_hashes = {x["signature_hash"] for x in test_set}
    overlap_count = len(train_hashes & test_hashes)
    assert overlap_count == 0, f"Phát hiện rò rỉ chữ ký giữa train và test: {overlap_count}"

    train_path = os.path.join(proc_dir, "train.jsonl")
    test_path = os.path.join(proc_dir, "test.jsonl")

    for path, dataset in ((train_path, train_set), (test_path, test_set)):
        with open(path, "w", encoding="utf-8") as fw:
            for rec in dataset:
                fw.write(json.dumps(rec, ensure_ascii=False) + "\n")

    train_sha = compute_file_sha256(train_path)
    test_sha = compute_file_sha256(test_path)

    # Tổng hợp thống kê EDA
    def summarize_split(records):
        tech_dist = Counter(r["ground_truth_technique"] for r in records)
        cat_dist = Counter(r["msu_category_name"] for r in records)
        fc_dist = Counter(str(r["function_code"]) for r in records)
        benign = tech_dist.get("BENIGN", 0)
        attack = len(records) - benign
        return {
            "total": len(records),
            "benign_count": benign,
            "attack_count": attack,
            "benign_ratio_pct": round(benign / len(records) * 100, 2) if records else 0.0,
            "attack_ratio_pct": round(attack / len(records) * 100, 2) if records else 0.0,
            "technique_distribution": dict(sorted(tech_dist.items())),
            "category_distribution": dict(sorted(cat_dist.items())),
            "function_code_distribution": dict(sorted(fc_dist.items())),
        }

    eda = {
        "dataset_name": "Mississippi State University (MSU) SCADA Gas Pipeline Modbus Dataset",
        "stix_knowledge_base": stix_meta,
        "raw_total_rows": total_raw_rows,
        "malformed_rows_removed": malformed_rows,
        "unique_payload_signatures": unique_signatures,
        "duplicate_rows_removed": duplicate_rows_removed,
        "ambiguous_header_collisions_removed": ambiguous_signatures_removed,
        "clean_unique_events": len(normalized_all),
        "raw_category_counts": {CATEGORY_NAMES[k]: v for k, v in sorted(raw_cat_counter.items())},
        "clean_overall": summarize_split(normalized_all),
        "train_split": summarize_split(train_set),
        "test_split": summarize_split(test_set),
    }

    manifest = {
        "project_code": "DT052",
        "system_name": "ICS-CTI Mapper",
        "prepared_at_utc": datetime.now(timezone.utc).isoformat(),
        "seed": SEED,
        "split_ratio": {"train": 0.80, "test": 0.20},
        "sources": {
            "stix_bundle": {
                "path": "data/stix_data/ics-attack.json",
                "source_url": "https://github.com/mitre-attack/attack-stix-data",
                "version": stix_meta["version"],
                "modified": stix_meta["modified"],
                "license": "Apache-2.0 / MITRE ATT&CK Terms of Use",
                "sha256": stix_meta["sha256"],
            },
            "ics_telemetry_dataset": {
                "path": "data/raw_logs/IanArffDataset.csv",
                "source_url": "https://github.com/ahsan-z-khan/IDS-Model-for-SCADA",
                "origin": "Morris & Gao, Mississippi State University Critical Infrastructure Protection Center",
                "license": "Public Academic Research Dataset (MSU SCADA Lab)",
                "sha256": raw_csv_sha,
            },
        },
        "processed_artifacts": {
            "train_jsonl": {
                "path": "data/processed/train.jsonl",
                "records": len(train_set),
                "sha256": train_sha,
            },
            "test_jsonl": {
                "path": "data/processed/test.jsonl",
                "records": len(test_set),
                "sha256": test_sha,
            },
        },
        "quality_checks": {
            "malformed_rows": malformed_rows,
            "duplicate_rows_removed": duplicate_rows_removed,
            "ambiguous_collisions_removed": ambiguous_signatures_removed,
            "train_test_signature_overlap": overlap_count,
            "zero_label_leakage_verified": True,
        },
        "schema_fields": list(normalized_all[0].keys()) if normalized_all else [],
    }

    with open(os.path.join(res_dir, "eda.json"), "w", encoding="utf-8") as f:
        json.dump(eda, f, ensure_ascii=False, indent=2)
    with open(os.path.join(res_dir, "manifest.json"), "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)

    print(f"[PREPARE_DATA] Tổng dòng thô: {total_raw_rows:,}")
    print(f"[PREPARE_DATA] Loại bỏ trùng lặp payload: {duplicate_rows_removed:,} | Loại xung đột header: {ambiguous_signatures_removed:,}")
    print(f"[PREPARE_DATA] Tập dữ liệu sạch duy nhất: {len(normalized_all):,} mẫu")
    print(f"[PREPARE_DATA] Train (80%, seed={SEED}): {len(train_set):,} mẫu | Test (20%): {len(test_set):,} mẫu | Overlap: {overlap_count}")
    return {"eda": eda, "manifest": manifest}


if __name__ == "__main__":
    prepare_dataset()
