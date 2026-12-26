import hashlib
import json
import os
from collections import Counter


class STIXKnowledgeBase:
    """
    Bộ nạp và truy vấn cơ sở tri thức MITRE ATT&CK for ICS theo chuẩn OASIS STIX 2.1.
    Hỗ trợ tra cứu O(1) theo mã kỹ thuật, quản lý trạng thái thu hồi (revoked) và biện pháp giảm thiểu.
    """

    # Bảng ánh xạ tương thích giữa mã kỹ thuật ICS kinh điển và mã cập nhật trong STIX v19.2
    LEGACY_TO_V19_MAP = {
        "T0855": "T1692.001",  # Unauthorized Command Message -> Unauthorized Message: Command Message
        "T0856": "T1692.002",  # Spoof Reporting Message -> Unauthorized Message: Reporting Message
    }

    def __init__(self, stix_path: str):
        if not os.path.exists(stix_path):
            raise FileNotFoundError(f"Không tìm thấy tệp STIX 2.1 tại: {stix_path}")
        self.stix_path = stix_path
        self.sha256 = ""
        self.collection_name = "MITRE ATT&CK for ICS"
        self.collection_version = "unknown"
        self.collection_modified = ""
        self.object_type_counts = {}
        self.techniques = {}
        self.tactics = {}
        self.mitigations = {}
        self._load_bundle()

    def _load_bundle(self) -> None:
        with open(self.stix_path, "rb") as fb:
            raw_bytes = fb.read()
        self.sha256 = hashlib.sha256(raw_bytes).hexdigest()
        bundle = json.loads(raw_bytes.decode("utf-8"))

        objects = bundle.get("objects", [])
        type_counter = Counter(obj.get("type", "unknown") for obj in objects)
        self.object_type_counts = dict(type_counter)

        for obj in objects:
            otype = obj.get("type")
            if otype == "x-mitre-collection":
                self.collection_name = obj.get("name", self.collection_name)
                self.collection_version = str(obj.get("x_mitre_version", "unknown"))
                self.collection_modified = obj.get("modified", "")
            elif otype == "x-mitre-tactic":
                ext_id = self._extract_mitre_id(obj)
                shortname = obj.get("x_mitre_shortname", "")
                if shortname:
                    self.tactics[shortname] = {
                        "tactic_id": ext_id or shortname,
                        "name": obj.get("name", shortname),
                        "shortname": shortname,
                    }
            elif otype == "course-of-action":
                mid = self._extract_mitre_id(obj)
                if mid:
                    self.mitigations[mid] = {
                        "mitigation_id": mid,
                        "name": obj.get("name", ""),
                        "revoked": bool(obj.get("revoked", False)),
                    }
            elif otype == "attack-pattern":
                tid = self._extract_mitre_id(obj)
                if tid:
                    phases = [
                        p.get("phase_name")
                        for p in obj.get("kill_chain_phases", [])
                        if p.get("phase_name")
                    ]
                    self.techniques[tid] = {
                        "technique_id": tid,
                        "stix_id": obj.get("id", ""),
                        "name": obj.get("name", ""),
                        "description": obj.get("description", ""),
                        "tactics": phases,
                        "platforms": obj.get("x_mitre_platforms", []),
                        "revoked": bool(obj.get("revoked", False)),
                        "deprecated": bool(obj.get("x_mitre_deprecated", False)),
                        "superseded_by": self.LEGACY_TO_V19_MAP.get(tid),
                    }

    @staticmethod
    def _extract_mitre_id(obj: dict):
        for ref in obj.get("external_references", []):
            if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                return ref["external_id"]
        return None

    def get_technique(self, tech_id: str):
        """Tra cứu thông tin kỹ thuật O(1). Tự động bổ sung thông tin mã kế nhiệm STIX v19.2 nếu có."""
        if not tech_id or tech_id == "BENIGN":
            return None
        info = self.techniques.get(tech_id)
        if not info:
            return None
        result = dict(info)
        sup_id = result.get("superseded_by")
        if sup_id and sup_id in self.techniques:
            sup_info = self.techniques[sup_id]
            result["v19_active_id"] = sup_id
            result["v19_active_name"] = sup_info["name"]
            if not result["tactics"]:
                result["tactics"] = sup_info["tactics"]
        else:
            result["v19_active_id"] = tech_id
            result["v19_active_name"] = result["name"]
        return result

    def get_metadata_summary(self) -> dict:
        active_techs = sum(
            1 for v in self.techniques.values() if not v["revoked"] and not v["deprecated"]
        )
        revoked_techs = sum(1 for v in self.techniques.values() if v["revoked"])
        return {
            "collection_name": self.collection_name,
            "version": self.collection_version,
            "modified": self.collection_modified,
            "sha256": self.sha256,
            "total_stix_objects": sum(self.object_type_counts.values()),
            "total_attack_patterns": len(self.techniques),
            "active_techniques": active_techs,
            "revoked_techniques": revoked_techs,
            "total_tactics": len(self.tactics),
            "total_mitigations": len(self.mitigations),
            "object_type_counts": self.object_type_counts,
        }
