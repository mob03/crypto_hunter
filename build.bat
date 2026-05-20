@echo off
echo  building crypto_hunter_go.exe...

go build -trimpath -ldflags="-s -w" -o bin/crypto_hunter_go.exe ./cmd

IF %ERRORLEVEL% NEQ 0 (
    echo.
    echo [Error]  
) ELSE (
    echo.
    echo [OK]  
)

echo.
pause