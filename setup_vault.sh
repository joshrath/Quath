#!/bin/bash

echo "=== MegaVault Setup for M3 Pro ==="

# Install/update dependencies
brew install python@3.12 ffmpeg cmake

# Create virtual environment (best practice)
python3.12 -m venv venv
source venv/bin/activate

# Install Python packages
pip install --upgrade pip
pip install fastapi uvicorn python-multipart opencv-python face-recognition resemblyzer cryptography keyring openai-whisper pyobjc-framework-Quartz aioapns2

echo "Setup complete! Activate with: source venv/bin/activate"
