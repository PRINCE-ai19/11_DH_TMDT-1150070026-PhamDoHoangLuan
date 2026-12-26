import json

class STIXKnowledgeBase:
    def __init__(self, stix_path: str):
        self.stix_path = stix_path
        self.techniques = {}
        self._load_knowledge_base()

    def _load_knowledge_base(self):
        """Nạp danh sách các Technique ATT&CK for ICS từ file JSON"""
        with open(self.stix_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        objects = data.get("objects", [])
        for obj in objects:
            if obj.get("type") == "attack-pattern":
                ext_refs = obj.get("external_references", [])
                tech_id = None
                for ref in ext_refs:
                    if ref.get("source_name") == "mitre-attack":
                        tech_id = ref.get("external_id")
                        break

                if tech_id:
                    self.techniques[tech_id] = {
                        "name": obj.get("name"),
                        "description": obj.get("description", ""),
                        "tactics": [phase.get("phase_name") for phase in obj.get("kill_chain_phases", [])]
                    }

    def get_technique(self, tech_id: str) -> dict:
        """Tra cứu thông tin chi tiết của một mã Technique ID (VD: T0855)"""
        return self.techniques.get(tech_id, None)