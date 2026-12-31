#!/usr/bin/env bash
# Публикация сборки в GitHub Releases — ВСЕГДА ОДИН актуальный тег и релиз.
#
#   - тег: vYYYY.MM.DD (сегодняшний, UTC);
#   - ассеты: geoip.dat, geosite.dat, *.sha256sum, MANIFEST.json
#     (имена и суффиксы .sha256sum — как ждёт roscomvpn-geo-sync);
#   - если релиз за сегодня уже есть и sha256 не изменились — ассеты не трогаем;
#   - все прочие релизы (и их теги) удаляются: в репозитории остаётся ровно один
#     релиз — актуальный (releases/latest/download/... всегда указывает на свежие файлы).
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
    echo "Ассеты не изменились: sha256 совпадают с релизом $TAG"
  else
    echo "Обновляю релиз $TAG"
    gh release upload "$TAG" "${ASSETS[@]}" --clobber
  fi
else
  echo "Создаю релиз $TAG"
  gh release create "$TAG" "${ASSETS[@]}" \
    --title "geo dat $TAG" \
    --generate-notes
fi

# Удаляем все прочие релизы и их теги — остаётся только актуальный.
while read -r old; do
  [ -z "$old" ] && continue
  echo "Удаляю старый релиз/тег: $old"
  gh release delete "$old" --yes --cleanup-tag || echo "  (не удалось удалить $old)"
done < <(gh release list --limit 100 --json tagName --jq '.[].tagName' | grep -vx "$TAG" || true)

