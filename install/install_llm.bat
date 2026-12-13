@echo off
rem Installs ThreatSift's language model into Ollama under the name the app asks for: threatsift-llm
cd /d "%~dp0"
where ollama >nul 2>nul || (echo Ollama is not installed. Install it from https://ollama.com/download first. & pause & exit /b 1)
if not exist "Qwen2.5-1.5B-Instruct.Q8_0.gguf" (echo Put Qwen2.5-1.5B-Instruct.Q8_0.gguf from the GitHub release in this folder first. & pause & exit /b 1)
ollama create threatsift-llm -f Modelfile || (echo Installing the model failed. & pause & exit /b 1)
echo.
echo Installed models:
ollama list
echo Done. Start ThreatSift: the System page should show the language model as running.
pause
