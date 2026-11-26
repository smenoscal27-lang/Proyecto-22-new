<#
.SYNOPSIS
    Script de empaquetado para la entrega final de AURUM BPM Credit Core.
.DESCRIPTION
    Genera un archivo AURUM_BPM_Entrega_Final.zip limpio y certificado,
    excluyendo dependencias pesadas (node_modules), repositorios .git y temporales,
    listo para su carga en Google Drive o envío a la rúbrica de calificación.
#>

[CmdletBinding()]
param(
    [string]$TargetZip = "AURUM_BPM_Entrega_Final.zip"
)

$ErrorActionPreference = "Stop"

Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host "      EMPAQUETADOR DE ENTREGA FINAL - AURUM BPM CREDIT CORE v2.0" -ForegroundColor Yellow
Write-Host "==============================================================================" -ForegroundColor Cyan
Write-Host ""

$baseDir = $PSScriptRoot
if (-not $baseDir) {
    $baseDir = Get-Location
}

$zipPath = Join-Path $baseDir $TargetZip
$tempDir = Join-Path $env:TEMP ("aurum_pack_" + [System.Guid]::NewGuid().ToString("N"))

if (Test-Path $zipPath) {
    Write-Host "[*] Eliminando archivo zip previo: $TargetZip" -ForegroundColor Gray
    Remove-Item -Path $zipPath -Force
}

Write-Host "[*] Preparando carpeta de consolidacion temporal..." -ForegroundColor Gray
New-Item -ItemType Directory -Path $tempDir -Force | Out-Null

# Definir carpetas y archivos a incluir
$itemsToCopy = @(
    "server.js",
    "database.js",
    "creditos.db",
    "package.json",
    "package-lock.json",
    ".env",
    ".env.example",
    "iniciar_proyecto.bat",
    "sistema_de_aprobaci_n_de_cr_ditos_bpm.html",
    "CREDENCIALES_OPERATIVAS.md",
    "MANUAL_DE_USO.md",
    "auth.controller.js",
    "auth.routes.js",
    "credit.controller.js",
    "credit.routes.js",
    "rule.controller.js",
    "rule.routes.js",
    "task.controller.js",
    "task.routes.js",
    "audit.controller.js",
    "audit.routes.js",
    "security.middleware.js",
    "security.logger.js",
    "test-credit-api.js",
    "test-db.js",
    "test-security.js",
    "verify-db-wal.js",
    "src",
    "public",
    "certs",
    "tests"
)

Write-Host "[*] Copiando componentes del motor bancario..." -ForegroundColor Cyan

foreach ($item in $itemsToCopy) {
    $sourcePath = Join-Path $baseDir $item
    if (Test-Path $sourcePath) {
        $destPath = Join-Path $tempDir $item
        if (Test-Path -Path $sourcePath -PathType Container) {
            Copy-Item -Path $sourcePath -Destination $destPath -Recurse -Force
            Write-Host "  [+] Directorio copiado: $item" -ForegroundColor Green
        } else {
            Copy-Item -Path $sourcePath -Destination $destPath -Force
            Write-Host "  [+] Archivo copiado:    $item" -ForegroundColor Green
        }
    } else {
        Write-Host "  [!] Advertencia: No se encontro el archivo opcional: $item" -ForegroundColor Yellow
    }
}

# Crear directorio logs vacio con archivo marcador
$logsDir = Join-Path $tempDir "logs"
New-Item -ItemType Directory -Path $logsDir -Force | Out-Null
Set-Content -Path (Join-Path $logsDir ".gitkeep") -Value "# Directorio de logs del sistema AURUM"

Write-Host ""
Write-Host "[*] Comprimiendo paquete final a formato ZIP..." -ForegroundColor Cyan
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($tempDir, $zipPath, [System.IO.Compression.CompressionLevel]::Optimal, $false)

# Limpiar carpeta temporal
Remove-Item -Path $tempDir -Recurse -Force

# Verificacion de tamano y checksum SHA-256
$zipFileInfo = Get-Item $zipPath
$sizeMB = [math]::Round($zipFileInfo.Length / 1MB, 2)
$hashInfo = Get-FileHash -Path $zipPath -Algorithm SHA256

Write-Host ""
Write-Host "==============================================================================" -ForegroundColor Green
Write-Host "             EMPAQUETADO FINAL CONCLUIDO CON EXITO" -ForegroundColor Yellow
Write-Host "==============================================================================" -ForegroundColor Green
Write-Host " Archivo Generado: $zipPath" -ForegroundColor White
Write-Host " Tamano:           $sizeMB MB" -ForegroundColor White
Write-Host " Integridad SHA256: $($hashInfo.Hash)" -ForegroundColor Cyan
Write-Host "==============================================================================" -ForegroundColor Green
Write-Host "Listo para subir a Google Drive o entregar al evaluador." -ForegroundColor White
Write-Host ""
