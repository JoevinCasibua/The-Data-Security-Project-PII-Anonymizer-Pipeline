@echo off
setlocal
cd /d "%~dp0"

:menu
cls
echo ============================================================
echo   PII Anonymizer Pipeline
echo ============================================================
echo.
echo   1. Run the security test suite (proves it catches PII)
echo   2. Anonymize the sample CSV (partial mask — readable)
echo   3. Anonymize the sample CSV (hash mode — irreversible)
echo   4. Anonymize YOUR OWN CSV file
echo   5. Try it live (paste text, see it masked)
echo   6. Open the output folder
echo   7. Quit
echo.
set /p choice="  Pick an option [1-7]: "

if "%choice%"=="1" goto tests
if "%choice%"=="2" goto sample_partial
if "%choice%"=="3" goto sample_hash
if "%choice%"=="4" goto custom_csv
if "%choice%"=="5" goto live
if "%choice%"=="6" goto open_out
if "%choice%"=="7" goto end
goto menu

:tests
echo.
echo Running test suite...
echo.
python -m pytest tests/ -v
echo.
pause
goto menu

:sample_partial
echo.
echo Anonymizing sample_data\customers.csv (partial mask)...
echo.
python -m pii_anonymizer sample_data\customers.csv out\clean.csv --report out\audit.json
echo.
echo Done. Output: out\clean.csv   Report: out\audit.json
echo.
pause
goto menu

:sample_hash
echo.
set /p salt="Enter a salt for the hash (any string, keep it secret): "
echo.
python -m pii_anonymizer sample_data\customers.csv out\clean_hashed.csv --strategy hash --salt "%salt%" --report out\audit_hashed.json
echo.
echo Done. Output: out\clean_hashed.csv
echo.
pause
goto menu

:custom_csv
echo.
set /p src="Drag your CSV file here (or type the path): "
echo.
python -m pii_anonymizer %src% out\custom_clean.csv --report out\custom_audit.json
echo.
echo Done. Output: out\custom_clean.csv   Report: out\custom_audit.json
echo.
pause
goto menu

:live
echo.
python tools\live.py
echo.
pause
goto menu

:open_out
if not exist out mkdir out
start "" "out"
goto menu

:end
endlocal
