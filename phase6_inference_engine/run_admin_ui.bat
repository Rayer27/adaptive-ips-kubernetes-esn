@echo off
echo ===================================================
echo   Adaptive IPS - Admin UI (View-Only)
echo ===================================================
echo.
echo Starting Streamlit dashboard on http://localhost:8501
echo Press Ctrl+C in this window to stop the UI.
echo.

cd /d "%~dp0"
streamlit run admin_ui.py --server.port 8501
