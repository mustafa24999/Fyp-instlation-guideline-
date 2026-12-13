"""The local LLM (Mustafa, 8 Dec 2026): a small LLM trained on the PhiUSIIL training names runs in Ollama on this
PC (no internet). ThreatSift asks it first; if Ollama is off, slow or gives no usable answer, the old model answers.
A fake Ollama is used here, so the tests never need Ollama installed."""
import json
import math
import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from threatsift import config  # noqa: E402
from threatsift.llm_model import LLMModel  # noqa: E402
from threatsift.llm_prompt import SYSTEM, question  # noqa: E402


class FakeOldModel:
    """Stands for the current Random Forest model (the fallback)."""
    meta = {"train_rows": 122662}

    def probability(self, url):
        return 0.6

    def score_url(self, url):
        return "old model answer"

    def score_file(self, data, facts):
        return None


def ollama_answer(first_tokens: dict) -> dict:
    """An Ollama /api/chat answer whose first word has these chances, e.g. {"Ph": 0.6, "safe": 0.3}."""
    top = [{"token": t, "logprob": math.log(p)} for t, p in first_tokens.items()]
    best = max(first_tokens, key=first_tokens.get)
    return {"message": {"role": "assistant", "content": best}, "done": True,
            "logprobs": [{"token": best, "logprob": math.log(first_tokens[best]), "top_logprobs": top}]}


class FakeOllama(httpx.BaseTransport):
    def __init__(self, first_tokens=None, fail=False):
        self.first_tokens = first_tokens or {"Ph": 0.5, "ph": 0.3, "safe": 0.2}
        self.fail, self.sent = fail, []

    def handle_request(self, request):
        if self.fail:
            raise httpx.ConnectError("Ollama is not running")
        self.sent.append(json.loads(request.content))
        return httpx.Response(200, json=ollama_answer(self.first_tokens))


def make(**kw):
    fake = FakeOllama(**kw)
    return LLMModel(FakeOldModel(), transport=fake), fake


def test_llm_chance_of_phishing_comes_from_its_first_word():
    llm, _ = make(first_tokens={"Ph": 0.5, "ph": 0.3, "safe": 0.2})      # 0.8 phishing vs 0.2 safe
    assert llm.probability("https://maybnak2u.com.my/") == pytest.approx(0.8)


def test_llm_is_asked_with_the_trained_words_and_fixed_settings():
    llm, fake = make()
    llm.probability("https://www.maybnak2u.com.my/login")
    sent = fake.sent[0]
    assert sent["model"] == config.LLM_MODEL
    assert sent["messages"] == [{"role": "system", "content": SYSTEM},
                                {"role": "user", "content": question("maybnak2u.com.my")}]
    assert sent["options"]["temperature"] == 0 and sent["options"]["seed"] == 42    # same input, same answer


def test_old_model_answers_when_ollama_is_off():
    llm, _ = make(fail=True)
    assert llm.probability("https://maybnak2u.com.my/") == 0.6
    assert llm.score_url("https://maybnak2u.com.my/") == "old model answer"


def test_old_model_answers_when_the_llm_says_neither_word():
    llm, _ = make(first_tokens={"Hello": 0.9, "The": 0.1})
    assert llm.probability("https://maybnak2u.com.my/") == 0.6


def test_known_genuine_sites_are_not_judged():
    llm, fake = make()
    assert llm.probability("https://www.maybank2u.com.my/") == 0.0 and fake.sent == []


def test_llm_points_and_reason_are_bounded_like_the_old_model():
    llm, _ = make(first_tokens={"Ph": 0.9, "safe": 0.1})
    ind = llm.score_url("https://maybnak2u.com.my/")
    assert ind.name == "AI_MODEL_RISK" and ind.weight == round(config.AI_MAX_POINTS * 0.9, 1)
    assert "LLM" in ind.description and "90%" in ind.description
    low, _ = make(first_tokens={"Ph": 0.2, "safe": 0.8})
    assert low.score_url("https://example-shop.com/") is None                    # under 50 %: no points


def test_llm_warns_only_from_ninety_percent():
    """Cut-off 0.9, chosen on the 2,000 kept-aside CHECK names (not the test set): there the LLM's false alarms
    fall to 1.4 %, close to the old model's 1.7 %, while it still catches more phishing (0.43 vs 0.355)."""
    almost, _ = make(first_tokens={"Ph": 0.85, "safe": 0.15})
    assert almost.report_from == 0.9
    assert almost.score_url("https://example-shop.com/") is None                 # 85 %: no points now
    sure, _ = make(first_tokens={"Ph": 0.95, "safe": 0.05})
    ind = sure.score_url("https://example-shop.com/")
    assert ind is not None and 2.7 <= ind.weight <= 3.0                        # 95 %: points (about 2.8-2.9)


def test_llm_reason_gives_the_llm_s_own_training_count():
    """The LLM learned from 58,528 website names. 122,662 is the OLD model's count (the fake old model above has
    it too); the LLM's reason showed it by mistake until 9 Dec 2026."""
    llm, _ = make(first_tokens={"Ph": 0.95, "safe": 0.05})
    ind = llm.score_url("https://example-shop.com/")
    assert "58,528" in ind.description and "122,662" not in ind.description


def test_the_app_starts_with_the_llm_in_front_of_the_old_model():
    from threatsift.ai_model import LocalAIModel
    from threatsift.llm_model import load_ai_model
    ai = load_ai_model()
    assert isinstance(ai, LLMModel) and isinstance(ai.fallback, LocalAIModel)


def test_warm_up_never_fails_when_ollama_is_off():
    llm, _ = make(fail=True)
    llm.warm_up()                                  # loads the LLM early; must not raise

class SleepingOllama(FakeOllama):
    """Ollama after it dropped the model from memory: the first quick question runs out of time (loading takes
    about 3.4 s, the app waits 2 s); once something waits long enough for it to load, it answers normally."""
    def __init__(self):
        super().__init__(first_tokens={"Ph": 0.95, "safe": 0.05})
        self.loaded = False

    def handle_request(self, request):
        if not self.loaded and request.extensions["timeout"]["read"] < 10:
            raise httpx.ReadTimeout("model still loading")
        self.loaded = True
        return super().handle_request(request)


def test_llm_that_was_dropped_from_memory_is_loaded_again():
    """Regression (9 Dec 2026, found by Mustafa): after 30 idle minutes Ollama drops the model; every 2-second
    question then gave up and stopped the reload, so the LLM never came back until the app restarted."""
    fake = SleepingOllama()
    llm = LLMModel(FakeOldModel(), transport=fake)
    assert llm.score_url("https://paypa1-secure-login.com/") == "old model answer"   # this check: backup model
    llm.loader.join(timeout=5)                         # the reload runs in the background, with a long wait
    assert fake.loaded
    assert llm.probability("https://paypa1-secure-login.com/") == pytest.approx(0.95)  # the LLM is back


def test_no_reload_is_started_when_ollama_is_not_running():
    llm, _ = make(fail=True)
    llm.probability("https://paypa1-secure-login.com/")
    assert llm.loader is None
