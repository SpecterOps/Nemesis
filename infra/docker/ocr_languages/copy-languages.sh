#!/bin/sh
# Copies Tesseract's data for the languages TIKA_OCR_LANGUAGES names ("eng chi_sim", "eng+deu", "script/Latin"), with
# English and Tesseract's configs, into /ocr-languages (document-conversion's TESSDATA_PREFIX). Only those languages
# are kept there. An unknown language stops it, naming the language.
set -eu
src=/opt/tessdata
dest=/ocr-languages
# English always, then each requested language once, in order
languages=eng
for language in $(printf '%s' "${TIKA_OCR_LANGUAGES:-}" | tr '+-' ' _'); do
  case " $languages " in *" $language "*) ;; *) languages="$languages $language" ;; esac
done

# Debian keeps the script models ("script/Latin" to Tesseract) beside the languages
source() { printf '%s/%s.traineddata' "$src" "${1#script/}"; }

for language in $languages; do
  [ -f "$(source "$language")" ] || {
    echo "Unknown OCR language in TIKA_OCR_LANGUAGES: $language (https://github.com/tesseract-ocr/tessdata_fast)" >&2
    exit 1
  }
done

find "$dest" -mindepth 1 -delete
cp -R "$src/configs" "$src/tessconfigs" "$src/pdf.ttf" "$src/osd.traineddata" "$dest/"
for language in $languages; do
  mkdir -p "$dest/$(dirname "$language")"
  cp "$(source "$language")" "$dest/$language.traineddata"
done
echo "OCR languages copied:" $languages
