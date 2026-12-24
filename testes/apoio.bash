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
    printf '%s' "${3:+${3%$'\n'}$'\n'}" >"$FALSOS/.$1.saida"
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

# systemctl de mentira. ATIVOS: unidades ativas e habilitadas, separadas por espaço.
# ESCUTA: resposta de "systemctl show ... Listen".
falso_systemctl() {
    cat >"$FALSOS/systemctl" <<'F'
#!/usr/bin/env bash
case "$1" in
    is-active|is-enabled) for u in "$@"; do [[ " $ATIVOS " == *" $u "* ]] && exit 0; done; exit 3 ;;
    show)  printf '%s\n' "$ESCUTA" ;;
    *)     echo "systemctl $*" >>"$CHAMADAS" ;;
esac
F
    chmod +x "$FALSOS/systemctl"
    export ATIVOS='' ESCUTA=''
}

# Prepara o ambiente de um módulo; todo pacote parece já instalado.
preparar_modulo() {
    MODULO="$1"
    export FAMILIA=debian USUARIO_ALVO=teste USUARIO_HOME="$SHT_RAIZ/home/teste" USUARIO_UID=1000
    falso dpkg-query 0 'install ok installed'
    falso rpm; falso pacman
}

# Um computador com interface gráfica instalada.
com_janelas() { mkdir -p "$SHT_RAIZ/usr/share/wayland-sessions"; : >"$SHT_RAIZ/usr/share/wayland-sessions/x.desktop"; }

# Roda o módulo pelo executor de verdade.
# shellcheck disable=SC2154  # output é definida pelo run do bats
rodar() { run bash "$REPO/lib/executor.sh" "$REPO/modulos/$MODULO.sh"; echo "$output"; }

# Número da primeira linha de $CHAMADAS que contém o texto.
linha() { grep -nF -- "$1" "$CHAMADAS" | head -1 | cut -d: -f1; }
