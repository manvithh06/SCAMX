#!/usr/bin/env bash
# Download Tesseract English language data into backend/data/tessdata.
#
# SCAMX keeps its own tessdata directory so OCR works without root access and
# without depending on how the distribution packaged tesseract's language files.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="$ROOT/backend/data/tessdata"
MODEL="$DEST/eng.traineddata"
URL="https://raw.githubusercontent.com/tesseract-ocr/tessdata_fast/main/eng.traineddata"

if ! command -v tesseract >/dev/null 2>&1; then
  echo "WARNING: the 'tesseract' binary was not found on PATH."
  echo "  Arch:   sudo pacman -S tesseract"
  echo "  Debian: sudo apt install tesseract-ocr"
  echo "  macOS:  brew install tesseract"
  echo "Screenshot scanning will report OCR as unavailable until it is installed."
  echo
fi

mkdir -p "$DEST"
if [[ -f "$MODEL" ]]; then
  echo "eng.traineddata already present at $MODEL"
else
  echo "Downloading eng.traineddata..."
  curl -fsSL -o "$MODEL" "$URL"
  echo "Saved $MODEL ($(du -h "$MODEL" | cut -f1))"
fi

echo
echo "Set this in your .env (already the default):"
echo "  TESSDATA_PREFIX=./backend/data/tessdata"
