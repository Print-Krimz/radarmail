@echo off
echo ==============================================
echo = Starting RadarMail Backend Server          =
echo ==============================================

:: Check if PostgreSQL is available via Docker
docker ps | findstr "radar-db-1" > nul
if errorlevel 1 (
    echo [!] Warning: PostgreSQL database container is not running.
    echo [!] Attempting to start just the database and redis via docker-compose...
    docker compose up -d db redis
)

echo.
echo [*] Starting FastAPI on http://localhost:8000
echo [*] API Documentation available at http://localhost:8000/docs
echo.

:: Run Uvicorn natively
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
    