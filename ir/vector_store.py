"""
Threat Intelligence Vector Store (FAISS)
---------------------------------------
Role:
- Store structured threat intelligence
- Enable semantic search over threat descriptions
"""

import json
import faiss
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from typing import List, Dict


class ThreatIntelligenceVectorStore:
    def __init__(self, json_path: str):
        """
        Load threat intelligence and build FAISS index
        """
        with open(json_path, "r") as f:
            self.threat_data: List[Dict] = json.load(f)

        # Text corpus used for semantic search
        self.documents = [
            f"{item['name']} {item['description']}"
            for item in self.threat_data
        ]

        # Convert text to vectors (deterministic, explainable)
        self.vectorizer = TfidfVectorizer(stop_words="english")
        vectors = self.vectorizer.fit_transform(self.documents).toarray()

        # Build FAISS index
        self.index = faiss.IndexFlatL2(vectors.shape[1])
        self.index.add(np.array(vectors).astype("float32"))

    def search(self, query: str, top_k: int = 1) -> List[Dict]:
        """
        Search vector store for relevant threat intelligence
        """
        query_vector = (
            self.vectorizer
            .transform([query])
            .toarray()
            .astype("float32")
        )

        _, indices = self.index.search(query_vector, top_k)

        results = []
        for idx in indices[0]:
            results.append(self.threat_data[idx])

        return results
