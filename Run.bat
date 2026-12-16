@echo off
echo Installing Flask (first time only)...
py -m pip install -r requirements.txt
echo.
echo Starting Password Strength Checker...
echo Open http://127.0.0.1:5000 in your browser
echo Press Ctrl+C to stop
echo.
start http://127.0.0.1:5000
py app.py
pause
