#!/usr/bin/env bash
# Testes rápidos: ShellCheck e bats, lado a lado.
# uso: testes/rodar.sh [ARQUIVO.bats...]
# Usa os programas locais se existirem; senão, um contêiner. Não altera o sistema.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

IMAGEM=localhost/sht-testes
alvos=()
for nome in "$@"; do alvos+=("testes/unidade/$(basename "$nome")"); done
[[ ${#alvos[@]} -gt 0 ]] || alvos=(testes/unidade)

mapfile -t scripts < <(git ls-files --cached --others --exclude-standard -- '*.sh' '*.bash' 'arquivos/bin/*' \
    | grep -vE '^(legado|src)/|^(03-host-hardening-secops|security-suite-opensuse)\.sh$')

if command -v shellcheck >/dev/null && command -v bats >/dev/null; then
    dentro() { "$@"; }
else
    motor=$(command -v podman || command -v docker) \
        || { echo "Instale shellcheck e bats, ou podman." >&2; exit 2; }
    IMAGEM+=":$(sha256sum testes/Containerfile | cut -c1-12)"   # muda junto com o Containerfile
    "$motor" image inspect "$IMAGEM" >/dev/null 2>&1 \
        || "$motor" build --quiet --tag "$IMAGEM" --file testes/Containerfile testes >/dev/null
    dentro() { "$motor" run --rm --security-opt label=disable --volume "$PWD:/repo:ro" "$IMAGEM" "$@"; }
fi

saida=$(mktemp -d); trap 'rm -rf "$saida"' EXIT
paralelo=()
if [[ -n "${motor:-}" ]] || command -v parallel >/dev/null; then paralelo=(--jobs 4); fi

dentro shellcheck "${scripts[@]}" >"$saida/shellcheck" 2>&1 & p1=$!
dentro bats "${paralelo[@]}" "${alvos[@]}" >"$saida/bats" 2>&1 & p2=$!
rc=0
wait "$p1" || rc=1
wait "$p2" || rc=1

cat "$saida/shellcheck" "$saida/bats"
if [[ $rc -eq 0 ]]; then echo "testes rápidos: ok"; else echo "testes rápidos: FALHOU"; fi
exit "$rc"
