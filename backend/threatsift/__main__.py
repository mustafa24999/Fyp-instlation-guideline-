"""Run the engine on its own:  python -m threatsift   (from the backend folder)."""
import uvicorn

from . import config
from .llm_model import load_ai_model
from .api import create_app

if __name__ == "__main__":
    app = create_app(ai_model=load_ai_model())
    print(f"ThreatSift engine on http://{config.HOST}:{config.PORT}  (docs: /docs)")
    print(f"API token file: {config.data_dir() / 'api_token.txt'}")
    uvicorn.run(app, host=config.HOST, port=config.PORT, log_level="info")
