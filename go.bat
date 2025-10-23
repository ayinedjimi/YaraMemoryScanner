@echo off
setlocal

echo ========================================
echo YARA Memory Scanner - Compilation
echo WinToolsSuite v3.0
echo ========================================
echo.

REM Vérifier cl.exe
where cl.exe >nul 2>&1
if %ERRORLEVEL% NEQ 0 (
    echo [ERREUR] Compilateur MSVC non trouve
    echo Executez depuis "Developer Command Prompt for VS"
    pause
    exit /b 1
)

set SRC=YaraMemoryScanner.cpp
set OUT=YaraMemoryScanner.exe
set LIBS=comctl32.lib psapi.lib user32.lib gdi32.lib comdlg32.lib

echo [1/2] Compilation %SRC%...
echo NOTE: Cette version utilise un moteur YARA simplifie
echo       Pour integration libyara complete, voir README.md
echo.

cl.exe /nologo /W4 /EHsc /O2 /std:c++17 /D_UNICODE /DUNICODE ^
    /Fe:%OUT% %SRC% ^
    /link %LIBS% /SUBSYSTEM:WINDOWS /MANIFEST:EMBED

if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [ERREUR] Echec de la compilation
    pause
    exit /b 1
)

echo.
echo [2/2] Nettoyage...
del *.obj 2>nul

echo.
echo ========================================
echo Compilation reussie: %OUT%
echo Taille:
dir /-C %OUT% | find ".exe"
echo ========================================
echo.
echo UTILISATION:
echo   %OUT%
echo.
echo NOTE: Format regles YARA simplifie
echo       Voir README.md pour exemples
echo.
pause
