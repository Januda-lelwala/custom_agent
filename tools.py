import json
from pathlib import Path

from workflow import Category


class Guidance:
    def __init__(self, data_dir: Path):
        self.policies = json.loads((data_dir / "catalog.json").read_text())
        self.advisories = json.loads((data_dir / "advisories.json").read_text())

    def search_security_policy(self, category: Category) -> dict:
        return self.policies[category]

    def find_security_advisory(self, category: Category) -> str | None:
        return self.advisories.get(category)

    def explain(self, category: Category) -> str:
        policy = self.search_security_policy(category)
        return f"{policy['guide']} Source: {policy['policy']} ({policy['title']})."
