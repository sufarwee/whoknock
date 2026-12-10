#!/bin/sh
# Sufarwee Dunyamat AKA SufarweeDeDev — FullStack Developer & SEO Expert, SEM Specialist, DevOps — https://github.com/sufarwee
set -e

cd "$(dirname "$0")"

if [ -x ./whoknock ]; then
  exec ./whoknock --web
elif command -v go >/dev/null 2>&1; then
  echo "Building native Go binary whoknock..."
  go build -o ./whoknock .
  exec ./whoknock --web
else
  echo "Go is required to build whoknock from source."
  echo "Install Go via Homebrew: brew install go"
  echo "Or download from: https://go.dev/dl/"
  printf "Press Enter to exit..."
  read -r _
  exit 1
fi
