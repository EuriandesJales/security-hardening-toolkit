#!/usr/bin/env bash
# Testes rápidos: ShellCheck, bats e pytest, lado a lado.
# uso: testes/rodar.sh [ARQUIVO.bats | test_ARQUIVO.py]...
# Usa os programas locais se existirem; senão, um contêiner. Não altera o sistema.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

IMAGEM=localhost/sht-testes
alvos=(); python=()
for nome in "$@"; do
    case "$nome" in
        *.py) python+=("testes/python/$(basename "$nome")") ;;
        *)    alvos+=("testes/unidade/$(basename "$nome")") ;;
    esac
done
if [[ $# -eq 0 ]]; then alvos=(testes/unidade); python=(testes/python); fi

mapfile -t scripts < <(git ls-files --cached --others --exclude-standard -- '*.sh' '*.bash' 'arquivos/bin/*' \
    | grep -v '^legado/')

if command -v shellcheck >/dev/null && command -v bats >/dev/null && python3 -c "import pytest, xdist, textual" 2>/dev/null; then
    dentro() { "$@"; }
else
    motor=$(command -v podman || command -v docker) \
        || { echo "Instale shellcheck, bats, pytest e textual, ou podman." >&2; exit 2; }
    IMAGEM+=":$(sha256sum testes/Containerfile | cut -c1-12)"   # muda junto com o Containerfile
    "$motor" image inspect "$IMAGEM" >/dev/null 2>&1 \
        || "$motor" build --quiet --tag "$IMAGEM" --file testes/Containerfile testes >/dev/null
    dentro() { "$motor" run --rm --security-opt label=disable --volume "$PWD:/repo:ro" "$IMAGEM" "$@"; }
fi

saida=$(mktemp -d); trap 'rm -rf "$saida"' EXIT
paralelo=()
if [[ -n "${motor:-}" ]] || command -v parallel >/dev/null; then paralelo=(--jobs 4); fi

dentro shellcheck "${scripts[@]}" >"$saida/shellcheck" 2>&1 & p1=$!
p2='' p3=''
if [[ ${#alvos[@]} -gt 0 ]]; then dentro bats "${paralelo[@]}" "${alvos[@]}" >"$saida/bats" 2>&1 & p2=$!; fi
if [[ ${#python[@]} -gt 0 ]]; then
    dentro python3 -m pytest -q -p no:cacheprovider --numprocesses 4 "${python[@]}" >"$saida/pytest" 2>&1 & p3=$!
fi
rc=0
for processo in "$p1" $p2 $p3; do wait "$processo" || rc=1; done

cat "$saida"/*
if [[ $rc -eq 0 ]]; then echo "testes rápidos: ok"; else echo "testes rápidos: FALHOU"; fi
exit "$rc"
