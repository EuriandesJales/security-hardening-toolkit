#!/usr/bin/env bash
# Roda um único módulo. Chamado por rodar_modulo, não pela pessoa.
set -euo pipefail

_aqui="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
for _lib in "$_aqui"/*.sh; do
    [[ "$_lib" == */executor.sh ]] && continue
    # shellcheck source=/dev/null
    . "$_lib"
done
carregar_familia "$FAMILIA"
# shellcheck source=/dev/null
. "$1"
instalar_modulo
