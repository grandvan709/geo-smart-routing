#!/usr/bin/env bash
# Публикация сборки в GitHub Releases.
#
#   - один релиз в сутки: тег vYYYY.MM.DD;
#   - ассеты: geoip.dat, geosite.dat, *.sha256sum, MANIFEST.json
#     (имена и суффиксы .sha256sum — как ждёт roscomvpn-geo-sync);
#   - повторный запуск в тот же день обновляет ассеты (--clobber);
#   - если sha256 не изменились — релиз не трогаем.
set -euo pipefail

cd "$(dirname "$0")/.."

TAG="v$(date -u +%Y.%m.%d)"
ASSETS=(
  release/geoip.dat
  release/geosite.dat
  release/geoip.dat.sha256sum
  release/geosite.dat.sha256sum
  release/MANIFEST.json
)

for f in "${ASSETS[@]}"; do
  if [ ! -f "$f" ]; then
    echo "нет файла $f — сначала python scripts/build_all.py"
    exit 1
  fi
done

if gh release view "$TAG" >/dev/null 2>&1; then
  tmp="$(mktemp -d)"
  gh release download "$TAG" --pattern "*.sha256sum" --dir "$tmp" --clobber >/dev/null 2>&1 || true
  same=1
  for f in geoip.dat.sha256sum geosite.dat.sha256sum; do
    if [ ! -f "$tmp/$f" ] || ! diff -q "$tmp/$f" "release/$f" >/dev/null 2>&1; then
      same=0
    fi
  done
  if [ "$same" = "1" ]; then
    echo "Изменений нет: sha256 совпадают с релизом $TAG — пропускаю публикацию"
    exit 0
  fi
  echo "Обновляю релиз $TAG"
  gh release upload "$TAG" "${ASSETS[@]}" --clobber
else
  echo "Создаю релиз $TAG"
  gh release create "$TAG" "${ASSETS[@]}" \
    --title "geo dat $TAG" \
    --generate-notes
fi
