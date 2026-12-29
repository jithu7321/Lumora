@echo off
title Lumora Server
echo Starting Lumora backend server...
start "" "http://localhost:8000/login"
python server.py
pause
