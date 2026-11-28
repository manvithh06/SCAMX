#!/usr/bin/env bash
# Download Tesseract language data (English, Hindi, Kannada) into
# backend/data/tessdata.
#
# SCAMX keeps its own tessdata directory so OCR works without root access and
# without depending on how the distribution packaged tesseract's language files.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="$ROOT/backend/data/tessdata"
BASE_URL="https://raw.githubusercontent.com/tesseract-ocr/tessdata_fast/main"
# English is required; Hindi and Kannada enable OCR of messages in those scripts.
LANGS=(eng hin kan)

if ! command -v tesseract >/dev/null 2>&1; then
  echo "WARNING: the 'tesseract' binary was not found on PATH."
  echo "  Arch:   sudo pacman -S tesseract"
  echo "  Debian: sudo apt install tesseract-ocr"
  echo "  macOS:  brew install tesseract"
  echo "Screenshot scanning will report OCR as unavailable until it is installed."
  echo
fi

mkdir -p "$DEST"
for lang in "${LANGS[@]}"; do
  model="$DEST/$lang.traineddata"
  if [[ -f "$model" ]]; then
    echo "$lang.traineddata already present"
  else
    echo "Downloading $lang.traineddata..."
    curl -fsSL -o "$model" "$BASE_URL/$lang.traineddata"
    echo "Saved $model ($(du -h "$model" | cut -f1))"
  fi
done

echo
echo "Set this in your .env (already the default):"
echo "  TESSDATA_PREFIX=./backend/data/tessdata"
