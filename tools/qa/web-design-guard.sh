#!/usr/bin/env bash
# GAI Web Design System Guard (WP-10 T4; design-system.md §9; QA_AUDIT.md §B9).
# Fails on:
#   1. Any reference to shadcn@latest (must stay pinned to shadcn@2.3.0).
#   2. Loss of GAI deep-blue --primary override (203.5 94% 26.1%) in globals.css.
#   3. Hand-picked hex colours or raw status colour classes outside token/theme files.
#   4. Any use of dangerouslySetInnerHTML in web/src.
#   5. Any localStorage token/OIDC storage in web/src.
set -euo pipefail

ROOT="${GAI_WEB_GUARD_ROOT:-$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)}"
WEB_DIR="$ROOT/web"

fail() {
  printf 'WEB DESIGN GUARD FAIL: %s\n' "$1" >&2
  exit 1
}

# 1. Never use shadcn@latest anywhere in web/ or docs/scripts.
if grep -rn --exclude-dir=node_modules --exclude-dir=dist 'shadcn@latest' "$WEB_DIR/package.json" "$WEB_DIR/components.json" "$WEB_DIR/package-lock.json" 2>/dev/null; then
  fail "shadcn@latest detected (must pin shadcn@2.3.0)"
fi

# 2. globals.css must preserve GAI's --primary deep-blue override (#045081).
GLOBALS_CSS="$WEB_DIR/src/styles/globals.css"
[[ -f "$GLOBALS_CSS" ]] || fail "Missing $GLOBALS_CSS"
if ! grep -qE -- '--primary:[[:space:]]*203\.5[[:space:]]+94%[[:space:]]+26\.1%' "$GLOBALS_CSS"; then
  fail "globals.css lost GAI --primary: 203.5 94% 26.1% (#045081) override"
fi

# 3. No hand-picked hex colours (#RRGGBB) or raw status classes outside approved token/theme files.
if [[ -d "$WEB_DIR/src" ]]; then
  while IFS= read -r -d '' file; do
    rel="${file#"$WEB_DIR"/}"
    case "$rel" in
      src/styles/*|src/lib/status.ts|src/lib/monaco-theme.ts|src/lib/contrast.ts|src/*.test.ts|src/*.test.tsx|src/**/*.test.ts|src/**/*.test.tsx)
        continue
        ;;
    esac
    if grep -nE '#[0-9a-fA-F]{6}\b' "$file" >/dev/null; then
      grep -nHE '#[0-9a-fA-F]{6}\b' "$file" >&2
      fail "Raw hex colour in $rel (use design tokens in globals.css / tailwind.config.ts)"
    fi
    if grep -nE '\bbg-(red|amber|emerald)-' "$file" >/dev/null; then
      grep -nHE '\bbg-(red|amber|emerald)-' "$file" >&2
      fail "Hand-picked status background class in $rel (use StatusBadge / lib/status.ts)"
    fi
  done < <(find "$WEB_DIR/src" -type f \( -name '*.ts' -o -name '*.tsx' -o -name '*.css' \) -print0)

  # 4. Never use dangerouslySetInnerHTML.
  if grep -rn 'dangerouslySetInnerHTML' "$WEB_DIR/src" >/dev/null 2>&1; then
    grep -rn 'dangerouslySetInnerHTML' "$WEB_DIR/src" >&2
    fail "dangerouslySetInnerHTML is forbidden in web/src"
  fi

  # 5. Never store tokens/OIDC credentials in localStorage (only theme preference is permitted).
  while IFS= read -r -d '' file; do
    rel="${file#"$WEB_DIR"/}"
    case "$rel" in
      src/auth/theme.tsx|src/*.test.ts|src/*.test.tsx|src/**/*.test.ts|src/**/*.test.tsx)
        continue
        ;;
    esac
    if grep -nE '\blocalStorage\b' "$file" >/dev/null; then
      grep -nH '\blocalStorage\b' "$file" >&2
      fail "localStorage access outside theme.tsx in $rel (tokens must remain in memory)"
    fi
  done < <(find "$WEB_DIR/src" -type f \( -name '*.ts' -o -name '*.tsx' \) -print0)
fi

printf 'web-design-guard: OK\n'
