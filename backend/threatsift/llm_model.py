"""
LLMModel: asks the local LLM (Mustafa, 8 Dec 2026), with the Random Forest model as a fallback.

The LLM is a small model (Qwen2.5-1.5B) trained in ai/llm/train_llm_colab.ipynb on the PhiUSIIL TRAINING names
only. It runs in Ollama on this PC: the website name goes to 127.0.0.1, never to the internet.

How the chance of phishing is worked out: the LLM was trained to answer one word, "phishing" or "safe". Ollama
reports how likely each possible FIRST piece of the answer is ("Ph", "ph", "safe", ...). ThreatSift adds up the
chances of the pieces that start "phishing" and of those that start "safe", and compares them:
    chance of phishing = phishing part / (phishing part + safe part)
Temperature 0 and a fixed seed make the same name always get the same answer.

If Ollama is not running, is too slow, or answers with neither word, the old model answers instead, so a link
check never fails because of the LLM.
"""
from __future__ import annotations

import math
import threading

import httpx

from . import config
from .ai_model import name_to_judge
from .brands import OFFICIAL_DOMAINS
from .genuine import GENUINE_SITES
from .indicators import Indicator
from .llm_prompt import ANSWERS, SYSTEM, question
from .url_analysis import InvalidURL, _is_ip, parse

# Points only when the LLM is 90 % or more sure (Mustafa's choice, 8 Dec 2026). Chosen on the 2,000 kept-aside
# CHECK names from the training part, never on the test set: at 0.5 the LLM flagged 20.5 % of genuine names there,
# at 0.9 only 1.4 % (the old model: 1.7 %) while still catching 43 % of phishing names.
REPORT_FROM = 0.9

# How many labelled website names the LLM learned from: 30,264 phishing + 30,264 genuine names from the PhiUSIIL
# training part, minus the 2,000 kept aside as check names (ai/data/llm/dataset_summary.json, "train_rows").
# Shown in the LLM's reason. (self.meta belongs to the old model: its 122,662 is a different model's count.)
TRAIN_ROWS = 58_528


def answer_word(token: str) -> str | None:
    """Which answer a first piece starts: "Ph" -> "phishing", " safe" -> "safe", "Hello" -> None."""
    t = token.strip().lower()
    if not t:
        return None
    for word in ANSWERS:
        if word.startswith(t) or t.startswith(word):
            return word
    return None


class LLMModel:
    """Implements engine.AIModel, like the old model, so the engine uses it in the same way."""

    def __init__(self, fallback, transport: httpx.BaseTransport | None = None):
        self.fallback = fallback                 # the Random Forest model (used when the LLM cannot answer)
        self.meta = fallback.meta                # the System page still shows the old model's facts
        self.report_from = REPORT_FROM
        self.client = httpx.Client(base_url=config.LLM_URL, transport=transport, trust_env=False,
                                   timeout=config.LLM_TIMEOUT_SECONDS)
        self.last_source = "old model"           # who gave the last answer: "LLM" or "old model"
        self.loader: threading.Thread | None = None   # a background reload of the LLM, when one was needed

    def ask_llm(self, name: str) -> float | None:
        """The LLM's chance (0-1) that this website name is phishing, or None if it could not answer."""
        body = {"model": config.LLM_MODEL, "stream": False, "logprobs": True, "top_logprobs": 20,
                "keep_alive": "30m",                       # stay loaded, so the next check is fast
                "options": {"temperature": 0, "seed": config.LLM_SEED, "num_predict": 1},
                "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": question(name)}]}
        try:
            reply = self.client.post("/api/chat", json=body)
            first = reply.json()["logprobs"][0]["top_logprobs"]
        except httpx.TimeoutException:
            # Ollama is running but too slow: usually it dropped the model from memory (after 30 idle minutes) and
            # loading takes about 3.4 s. Giving up also stops the load, so load it again in the background with a
            # long wait; this check uses the old model, the next ones the LLM (found by Mustafa, 9 Dec 2026).
            self.load_in_background()
            return None
        except (httpx.HTTPError, KeyError, IndexError, TypeError, ValueError):
            return None                                  # Ollama off, or an answer we cannot read
        totals = {word: 0.0 for word in ANSWERS}
        for piece in first:
            word = answer_word(piece["token"])
            if word:
                totals[word] += math.exp(piece["logprob"])   # logprob -> chance
        both = totals["phishing"] + totals["safe"]
        if both == 0:
            return None
        return totals["phishing"] / both

    def probability(self, url: str) -> float | None:
        self.last_source = "old model"                  # until the LLM really answers for this link
        try:
            p = parse(url)
        except InvalidURL:
            return None
        if _is_ip(p.host) or not p.domain:              # bare IPs are already scored by RAW_IP_HOST
            return None
        if p.registered in OFFICIAL_DOMAINS or p.registered in GENUINE_SITES:
            return 0.0                                  # a known genuine website is not judged by its name
        chance = self.ask_llm(name_to_judge(p)[2])
        if chance is None:
            return self.fallback.probability(url)
        self.last_source = "LLM"
        return chance

    def score_url(self, url: str) -> Indicator | None:
        prob = self.probability(url)
        if self.last_source != "LLM":
            return self.fallback.score_url(url)          # the old model's own points and words
        if prob is None or prob < self.report_from:
            return None
        site = name_to_judge(parse(url))[2]
        return Indicator(
            name="AI_MODEL_RISK", category="AI model", weight=round(config.AI_MAX_POINTS * prob, 1),
            description=(f"ThreatSift's local LLM, trained on {TRAIN_ROWS:,} labelled website names "
                         f"and running only on this PC, rates the website name '{site}' {prob:.0%} likely to be "
                         "phishing."),
            evidence=f"{prob:.4f}")

    def score_file(self, data: bytes, facts) -> Indicator | None:
        """The LLM only judges website names; files go to the file AI through the old model."""
        return self.fallback.score_file(data, facts)

    def status(self) -> dict:
        """For the System page: is Ollama answering on this PC, and is the trained LLM installed in it?
        Asks Ollama for its list of models (1 second at most); never raises."""
        try:
            reply = self.client.get("/api/tags", timeout=1.0)
            names = [m.get("name", "") for m in reply.json().get("models", [])]
        except (httpx.HTTPError, ValueError, AttributeError):
            return {"running": False, "installed": False}
        # Ollama adds a tag to each name, e.g. "threatsift-llm:latest"
        return {"running": True, "installed": any(n.split(":")[0] == config.LLM_MODEL for n in names)}

    def load_in_background(self) -> None:
        """Start warm_up in a background thread, unless one is already running."""
        if self.loader is not None and self.loader.is_alive():
            return
        self.loader = threading.Thread(target=self.warm_up, name="threatsift-llm-reload", daemon=True)
        self.loader.start()

    def warm_up(self) -> None:
        """Ask once at start-up (with a long wait) so Ollama loads the LLM into memory. The first load takes a few
        seconds; after that a check takes about 0.1 s. Run in the background; never raises."""
        try:
            self.client.post("/api/chat", timeout=60, json={
                "model": config.LLM_MODEL, "stream": False, "keep_alive": "30m",
                "options": {"temperature": 0, "seed": config.LLM_SEED, "num_predict": 1},
                "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": question("example.com")}]})
        except httpx.HTTPError:
            pass


def load_ai_model() -> LLMModel | None:
    """The AI the app uses: the local LLM in front of the shipped Random Forest model. None (rules only) if the
    Random Forest file is missing, as before."""
    from .ai_model import load_default_model
    forest = load_default_model()
    return LLMModel(forest) if forest is not None else None
