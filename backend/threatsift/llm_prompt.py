"""
The exact words used to ask the local LLM about a website name (LLM model, Mustafa, 8 Dec 2026).

Training (ai/llm/make_llm_dataset.py) and the app (llm_model.py) both import these lines, so the model is asked
in exactly the words it was trained on. The model answers with ONE word: "phishing" or "safe".
"""
SYSTEM = ("You check website names for phishing. Answer with one word: phishing or safe.")


def question(name: str) -> str:
    """The question for one website name, e.g. 'Website name: maybnak2u.com.my'."""
    return f"Website name: {name}"


ANSWERS = ("phishing", "safe")
