# shellcheck shell=bash
# Apoio dos testes de unidade: sistema de arquivos e comandos de mentira.

bats_require_minimum_version 1.5.0
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export REPO

# Cria uma raiz temporária e uma pasta de comandos falsos no início do PATH.
preparar() {
    export SHT_RAIZ="$BATS_TEST_TMPDIR/raiz"
    export SHT_MOTIVO="$BATS_TEST_TMPDIR/motivo"
    export SHT_PENDENCIAS="$BATS_TEST_TMPDIR/pendencias"
    export CHAMADAS="$BATS_TEST_TMPDIR/chamadas"
    export FALSOS="$BATS_TEST_TMPDIR/falsos"
    mkdir -p "$SHT_RAIZ" "$FALSOS"
    : >"$SHT_MOTIVO"; : >"$SHT_PENDENCIAS"; : >"$CHAMADAS"
    export PATH="$FALSOS:$PATH"
}

# falso NOME [CODIGO] [SAIDA]: comando que registra a chamada, imprime SAIDA e sai com CODIGO.
falso() {
    printf '%s' "${3:-}" >"$FALSOS/.$1.saida"
    cat >"$FALSOS/$1" <<FIM
#!/usr/bin/env bash
printf '%s\n' "$1\${*:+ \$*}" >>"\$CHAMADAS"
cat "$FALSOS/.$1.saida"
exit ${2:-0}
FIM
    chmod +x "$FALSOS/$1"
}

# etckeeper de mentira sobre um git de verdade, em $SHT_RAIZ/etc.
falso_etckeeper() {
    cat >"$FALSOS/etckeeper" <<'F'
#!/usr/bin/env bash
g() { git -C "$SHT_RAIZ/etc" "$@"; }
case "$1" in
    init)    g init -q ;;
    unclean) [[ -n "$(g status --porcelain)" ]] ;;
    commit)  [[ -z "${COMMIT_FALHA:-}" ]] || exit 1; g add -A && g commit -q -m "$2" ;;
esac
F
    chmod +x "$FALSOS/etckeeper"
}
