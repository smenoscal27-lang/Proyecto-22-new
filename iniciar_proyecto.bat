@echo off
title AURUM BPM Credit Core - Servidor Bancario
color 0A
cls
echo ==============================================================================
echo           AURUM BPM CREDIT CORE - SISTEMA DE APROBACION DE CREDITOS
echo ==============================================================================
echo.
echo [*] Verificando entorno de ejecucion Node.js...
node -v >nul 2>&1
if %errorlevel% neq 0 (
    echo [-] Error: Node.js no esta instalado o no se encuentra en el PATH.
    echo     Por favor instale Node.js version 18 o superior para continuar.
    pause
    exit /b 1
)

echo [+] Node.js detectado correctamente.
echo.

if not exist "node_modules\" (
    echo [*] Directorio node_modules no encontrado. Instalando dependencias necesarias...
    call npm install
    if %errorlevel% neq 0 (
        echo [-] Error al instalar las dependencias con npm.
        pause
        exit /b 1
    )
    echo [+] Dependencias instaladas satisfactoriamente.
) else (
    echo [+] Modulos de Node.js verificados.
)

echo.
echo [*] Abriendo interfaz de usuario en el navegador predeterminado...
start http://localhost:3000

echo.
echo ==============================================================================
echo [*] Iniciando Motor BPM de Creditos en puertos 3000 (HTTP) y 3443 (HTTPS TLS)...
echo [*] Presione CTRL+C para detener el servidor de forma segura.
echo ==============================================================================
echo.

node server.js

pause