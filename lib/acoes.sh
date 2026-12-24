# shellcheck shell=bash
# Toda alteração no sistema passa por aqui: é o que garante o --dry-run.
# SHT_RAIZ só é usada nos testes, para trabalhar numa pasta temporária.

simulando() { [[ "${SHT_SIMULAR:-0}" == 1 ]]; }

executar() {
    if simulando; then printf '[simulação] %s\n' "$*"; return 0; fi
    "$@"
}

# Mensagem de algo concluído. Na simulação não aparece, porque nada foi feito.
feito() { simulando || log "$@"; }

# Mesmo conteúdo? O cmp não serve: o pacote diffutils falta em sistemas mínimos.
iguais() {
    local a b
    a=$(sha256sum 2>/dev/null <"$1") && b=$(sha256sum 2>/dev/null <"$2") && [[ "$a" == "$b" ]]
}

# gravar_arquivo DEST [MODO]: grava a entrada padrão, só se o conteúdo mudou.
# Define ARQUIVO_MUDOU. Use redirecionamento, não pipe, para a variável chegar a quem chamou.
gravar_arquivo() {
    local destino="${SHT_RAIZ:-}$1" modo="${2:-0644}" pasta tmp
    ARQUIVO_MUDOU=1
    if simulando; then
        cat >/dev/null
        printf '[simulação] gravar %s\n' "$1"
        return 0
    fi
    pasta=$(dirname "$destino")
    mkdir -p "$pasta"
    tmp=$(mktemp "$pasta/.sht.XXXXXX")
    if ! cat >"$tmp"; then rm -f "$tmp"; return 1; fi
    chmod "$modo" "$tmp"
    if [[ -f "$destino" && ! -L "$destino" ]] && iguais "$tmp" "$destino"; then
        # shellcheck disable=SC2034  # lida por quem chama
        ARQUIVO_MUDOU=0
        rm -f "$tmp"
        chmod "$modo" "$destino"
    else
        mv -f "$tmp" "$destino" || { rm -f "$tmp"; return 1; }
    fi
}

remover_arquivo() {
    if simulando; then printf '[simulação] remover %s\n' "$1"; return 0; fi
    rm -f -- "${SHT_RAIZ:-}$1"
}

# Guarda ARQ fora das pastas de configuração e imprime onde ficou.
# Se ARQ não existe, guarda essa informação: restaurar então apaga o arquivo.
copia_de_seguranca() {
    local origem="${SHT_RAIZ:-}$1" base="${SHT_RAIZ:-}/var/lib/secops/copias" copia
    if simulando; then printf '%s\n' "$base/simulação$1"; return 0; fi
    (umask 077; mkdir -p "$base")
    copia=$(mktemp -d "$base/$(date +%Y%m%d-%H%M%S).XXXXXX")/$(basename "$1")
    if [[ -e "$origem" || -L "$origem" ]]; then
        cp -a -- "$origem" "$copia"
    else
        : >"$copia.ausente"
    fi
    printf '%s\n' "$copia"
}

restaurar_copia() {
    local copia="$1" destino="${SHT_RAIZ:-}$2"
    if simulando; then return 0; fi
    if [[ -e "$copia.ausente" ]]; then rm -f -- "$destino"; return; fi
    [[ -e "$copia" || -L "$copia" ]] || return 1
    rm -f -- "$destino"
    cp -a -- "$copia" "$destino"
}
