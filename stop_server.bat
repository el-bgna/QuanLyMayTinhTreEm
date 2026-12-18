@echo off
taskkill /FI "WINDOWTITLE eq OGK-Server (8000)*" /T /F >nul 2>&1
taskkill /FI "WINDOWTITLE eq OGK-Dashboard (8001)*" /T /F >nul 2>&1