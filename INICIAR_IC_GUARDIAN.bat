@echo off
setlocal
cd /d "%~dp0"

echo ==========================================
echo   IC Guardian - Monitoramento de Rede
echo ==========================================
echo.

if not exist ".venv\Scripts\python.exe" (
    echo Criando ambiente virtual...
    py -3 -m venv .venv
    if errorlevel 1 (
        echo ERRO: Python 3 nao encontrado.
        echo Instale o Python e marque "Add Python to PATH".
        pause
        exit /b 1
    )
)

echo Instalando/atualizando dependencias...
".venv\Scripts\python.exe" -m pip install --upgrade pip >nul
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo.
    echo Falha ao instalar dependencias.
    pause
    exit /b 1
)

if not exist ".env" (
    copy ".env.exemplo" ".env" >nul
)

for /f "usebackq tokens=1,* delims==" %%A in (".env") do (
    if not "%%A"=="" if not "%%A:~0,1"=="#" set "%%A=%%B"
)

echo.
echo Abrindo http://localhost:8001
start "" http://localhost:8001
echo.
echo Para encerrar, feche esta janela ou pressione CTRL+C.
echo.
".venv\Scripts\python.exe" -m uvicorn app:app --host 0.0.0.0 --port 8001
