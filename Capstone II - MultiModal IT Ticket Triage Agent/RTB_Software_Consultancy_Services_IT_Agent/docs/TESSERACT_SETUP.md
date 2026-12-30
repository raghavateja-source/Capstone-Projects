# Tesseract OCR Local Setup Guide

To enable **real offline text extraction** from newly uploaded screenshots (no paid API required), install both the Python wrapper (`pytesseract`) and the native **Tesseract-OCR** binary.

> The agent automatically detects Tesseract on `PATH` and in standard Windows install paths (`C:\Program Files\Tesseract-OCR\tesseract.exe`). You can also override the path with the `TESSERACT_CMD` environment variable.

## 1. Install the Python Package
```bash
pip install pytesseract pillow
```

## 2. Install the Tesseract-OCR Binary

### Windows (10 / 11)
- **Option A — winget (recommended):**
  ```powershell
  winget install --id UB-Mannheim.TesseractOCR -e
  ```
- **Option B — Installer:**
  1. Download the 64-bit Windows installer from UB-Mannheim Tesseract releases.
  2. Install to `C:\Program Files\Tesseract-OCR\`.
  3. (Optional) Add `C:\Program Files\Tesseract-OCR` to your system `PATH`.

### macOS (Homebrew)
```bash
brew install tesseract
```

### Linux (Ubuntu / Debian)
```bash
sudo apt-get update && sudo apt-get install -y tesseract-ocr
```

## 3. Verify Installation
```bash
tesseract --version
python -c "import pytesseract; print('pytesseract ready')"
```

## 4. Custom Path Override (Optional)
If Tesseract is installed in a non-standard directory:
```powershell
# Windows PowerShell
$env:TESSERACT_CMD = "D:\Tools\Tesseract-OCR\tesseract.exe"
```
```bash
# macOS / Linux
export TESSERACT_CMD=/custom/path/to/tesseract
```

## 5. Graceful Fallback Behavior
If Tesseract is not installed yet, the app will still run without crashing:
- Known benchmark screenshots (`data/tickets.json`) use *curated offline visual cues (demo mode)*.
- Brand-new uploaded screenshots pass the Pillow sharpness/crop quality check and are processed using your typed description, auto-created ticket metadata, and optional `.log` file.
