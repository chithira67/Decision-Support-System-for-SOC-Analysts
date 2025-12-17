from typing import Dict, List
from langchain.chat_models import ChatOpenAI
from langchain.schema import SystemMessage, HumanMessage


class ResponseRecommendationAgent:
    """
    Response Recommendation Agent (LLM)
    -----------------------------------
    Responsibility:
    - Explain detected threats in human-readable language
    - Recommend mitigation steps
    - Use ONLY provided threat intelligence (no hallucination)
    """

    def __init__(self, model_name: str = "gpt-3.5-turbo"):
        self.llm = ChatOpenAI(model=model_name, temperature=0)

    def generate_response(
        self,
        detected_threat: str,
        threat_intel: List[Dict]
    ) -> str:
        """
        Generate a grounded response based on detected threat and IR data.
        """

        if not threat_intel:
            return "No relevant threat intelligence found."

        threat = threat_intel[0]

        system_prompt = SystemMessage(
            content=(
                "You are a cybersecurity incident response assistant. "
                "You must ONLY use the provided threat intelligence. "
                "Do NOT add external knowledge or assumptions."
            )
        )

        human_prompt = HumanMessage(
            content=f"""
Detected Threat:
{detected_threat}

Threat Intelligence:
ID: {threat['id']}
Name: {threat['name']}
Category: {threat['category']}
Description: {threat['description']}
Mitigation Steps: {', '.join(threat['mitigation'])}

Tasks:
1. Explain the incident in simple terms.
2. List recommended mitigation steps.
3. Keep the response concise and professional.
"""
        )

        response = self.llm([system_prompt, human_prompt])
        return response.content
