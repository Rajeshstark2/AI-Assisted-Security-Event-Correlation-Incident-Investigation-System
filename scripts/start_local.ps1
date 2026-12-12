$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

Write-Host "Applying Alembic database migrations..."
Push-Location (Join-Path $Root "backend")
.\.venv\Scripts\alembic.exe upgrade head
Pop-Location

Write-Host "Starting FastAPI backend on http://127.0.0.1:8000 ..."
Start-Process -FilePath (Join-Path $Root "backend\.venv\Scripts\uvicorn.exe") `
  -ArgumentList "app.main:app", "--host", "127.0.0.1", "--port", "8000" `
  -WorkingDirectory (Join-Path $Root "backend")

Write-Host "Starting Vite frontend on http://127.0.0.1:5173 ..."
Start-Process -FilePath "node" `
  -ArgumentList "./node_modules/vite/bin/vite.js", "--host", "127.0.0.1", "--port", "5173" `
  -WorkingDirectory (Join-Path $Root "frontend")

Write-Host "Services started. Open http://127.0.0.1:5173 in your browser."
