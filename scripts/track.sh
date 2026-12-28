#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "=== Korus Repository Tracker ==="
echo "Commits: $(git rev-list --count HEAD 2>/dev/null || echo 0)"
echo "Latest commit: $(git log -1 --oneline 2>/dev/null || echo 'none')"
echo ""
echo "--- Lines of Code by Area ---"
printf "%-25s %10s %10s\n" "Area" "Files" "Lines"
printf "%-25s %10s %10s\n" "----" "-----" "-----"

count_dir() {
  local label="$1"
  local dir="$2"
  local ext="$3"
  if [ -d "$dir" ]; then
    local files lines
    files=$(find "$dir" -type f -name "*.$ext" | wc -l | tr -d ' ')
    if [ "$files" -gt 0 ]; then
      lines=$(find "$dir" -type f -name "*.$ext" -print0 | xargs -0 cat | wc -l | tr -d ' ')
    else
      lines=0
    fi
    printf "%-25s %10s %10s\n" "$label" "$files" "$lines"
  fi
}

for crate in crates/*; do
  [ -d "$crate" ] && count_dir "$(basename "$crate")" "$crate/src" "rs"
done
count_dir "examples (.kor)" "examples" "kor"
e2e_files=$(find crates -path "*/tests/*.rs" | wc -l | tr -d ' ')
e2e_lines=$(find crates -path "*/tests/*.rs" -print0 | xargs -0 cat 2>/dev/null | wc -l | tr -d ' ')
printf "%-25s %10s %10s\n" "e2e tests (.rs)" "$e2e_files" "$e2e_lines"
count_dir "docs (.md)" "docs" "md"

total_rs=$(find crates tests -type f -name "*.rs" 2>/dev/null | xargs -r cat | wc -l | tr -d ' ')
total_kor=$(find examples tests -type f -name "*.kor" 2>/dev/null | xargs -r cat | wc -l | tr -d ' ')
echo ""
echo "Total Rust LOC:  $total_rs"
echo "Total Korus LOC: $total_kor"
