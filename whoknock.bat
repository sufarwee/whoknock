@echo off
REM Sufarwee Dunyamat AKA SufarweeDeDev — FullStack Developer & SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee
cd /d "%~dp0"

if exist whoknock.exe (
  whoknock.exe --web
  goto :eof
)

where go >nul 2>nul
if %errorlevel%==0 (
  echo Building native Go binary whoknock.exe...
  go build -o whoknock.exe .
  if %errorlevel%==0 (
    whoknock.exe --web
    goto :eof
  )
)

echo Go is required to build whoknock.exe from source.
echo Install Go via winget: winget install GoLang.Go
echo Or download from: https://go.dev/dl/
pause
