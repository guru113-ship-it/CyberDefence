$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $projectRoot

Write-Host "Stopping project stack and removing project-bound resources..." -ForegroundColor Cyan
docker compose down --volumes --remove-orphans

Write-Host "Pruning stopped containers, unused networks, dangling images, and unused volumes..." -ForegroundColor Cyan
docker system prune -af --volumes

Write-Host "Rebuilding the stack from a clean slate..." -ForegroundColor Cyan
docker compose build --no-cache

Write-Host "Starting the stack..." -ForegroundColor Cyan
docker compose up -d

Write-Host "Current container status:" -ForegroundColor Cyan
docker compose ps
