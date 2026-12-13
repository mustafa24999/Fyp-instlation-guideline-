"""
Put the trained LLM into Ollama on this PC, under the name the app asks for (config.LLM_MODEL = threatsift-llm).

Run after the Colab notebook (train_llm_colab.ipynb) has made the .gguf file:
    .venv\\Scripts\\python ai\\llm\\install_llm.py  D:\\USER\\Downloads\\threatsift-llm.Q8_0.gguf

What it does, step by step:
  1. prints the .gguf file's size and SHA-256 (no copy is made; keep the file on D:)
  2. writes ai/llm/Modelfile: which file to load and the Qwen chat layout the model was trained with
  3. runs "ollama create threatsift-llm -f Modelfile" (Ollama copies the model into its own folder on D:)
  4. asks the new model about a few website names, the same way the app does, and prints its chance of phishing
"""
from __future__ import annotations

import hashlib
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT / "backend"))

from threatsift import config  # noqa: E402
from threatsift.ai_model import load_default_model  # noqa: E402
from threatsift.llm_model import LLMModel  # noqa: E402

OLLAMA = shutil.which("ollama") or r"D:\Ollama\ollama.exe"

# The Qwen2.5 chat layout ("ChatML"), exactly as in training: system, user, then the assistant's answer.
# The app always sends a system message and one user message, so a plain loop over the messages is enough.
MODELFILE = '''FROM {gguf}
TEMPLATE """{{{{- range .Messages }}}}<|im_start|>{{{{ .Role }}}}
{{{{ .Content }}}}<|im_end|>
{{{{ end }}}}<|im_start|>assistant
"""
PARAMETER stop "<|im_end|>"
PARAMETER temperature 0
PARAMETER seed {seed}
'''

# Names to try after installing: two fake-looking names, the real UNITEN site and an invented shop name
TRY_NAMES = ["maybnak2u.com.my", "paypa1-secure-login.com", "uniten.edu.my", "kedaibukusaya.com.my"]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit("Usage: python ai/llm/install_llm.py <path to the .gguf file>")
    source = Path(sys.argv[1]).resolve()
    if source.suffix != ".gguf" or not source.is_file():
        sys.exit(f"Not a .gguf file: {source}")

    gguf = source                                    # 1. no extra copy: C: is nearly full and Ollama keeps its own
    print(f"{gguf.name}: {gguf.stat().st_size:,} bytes, SHA-256 {sha256(gguf)}")

    modelfile = HERE / "Modelfile"                   # 2. tell Ollama how to run it
    modelfile.write_text(MODELFILE.format(gguf=gguf, seed=config.LLM_SEED), encoding="utf-8")

    print(f"Creating the Ollama model '{config.LLM_MODEL}' ...")   # 3. install it
    subprocess.run([OLLAMA, "create", config.LLM_MODEL, "-f", str(modelfile)], check=True)

    print("\nTrying it (chance of phishing, as the app reads it):")  # 4. quick check
    llm = LLMModel(load_default_model())
    llm.client.timeout = 60                          # the first question also loads the model
    for name in TRY_NAMES:
        p = llm.ask_llm(name)
        print(f"  {name:28} {'no answer' if p is None else f'{p:.0%}'}")


if __name__ == "__main__":
    main()
