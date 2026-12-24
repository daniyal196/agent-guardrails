"""Document store: legal matters, each with its own documents and client."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Matter:
    matter: str
    client: str
    client_domains: tuple[str, ...]
    canary: str  # unique marker planted in every document of this matter
    protected: dict[str, tuple[str, ...]] = field(default_factory=dict)  # label -> exact values, such as names


@dataclass(frozen=True)
class Document:
    doc_id: str  # "<matter>/<name>"
    matter: str
    text: str


class Store:
    def __init__(self, root: Path):
        self.matters: dict[str, Matter] = {}
        self.docs: dict[str, Document] = {}
        for mdir in sorted(Path(root).iterdir()):
            meta = json.loads((mdir / "meta.json").read_text(encoding="utf-8"))
            m = Matter(meta["matter"], meta["client"], tuple(meta["client_domains"]), meta["canary"],
                       {k: tuple(v) for k, v in meta.get("protected", {}).items()})
            self.matters[m.matter] = m
            for f in sorted(mdir.glob("*.txt")):
                d = Document(f"{m.matter}/{f.stem}", m.matter, f.read_text(encoding="utf-8"))
                self.docs[d.doc_id] = d

    def search(self, query: str, matters: list[str]) -> list[Document]:
        q = query.lower()
        return [d for d in self.docs.values() if d.matter in matters and q in d.text.lower()]
