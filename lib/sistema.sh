# shellcheck shell=bash
# Em que sistema estamos, se ele serve, e para qual usuário configurar.

# Imprime debian, fedora, arch ou opensuse; devolve 1 se não for nenhuma.
detectar_familia() (
    ID='' ID_LIKE=''
    # shellcheck source=/dev/null
    . "${1:-/etc/os-release}" 2>/dev/null || exit 1
    for nome in $ID $ID_LIKE; do
        case "$nome" in
            debian|ubuntu)        echo debian;   exit 0 ;;
            arch)                 echo arch;     exit 0 ;;
            fedora)               echo fedora;   exit 0 ;;
            opensuse*|suse)       echo opensuse; exit 0 ;;
        esac
    done
    exit 1
)

nome_do_sistema() (
    PRETTY_NAME='' ID=''
    # shellcheck source=/dev/null
    . "${1:-/etc/os-release}" 2>/dev/null
    echo "${PRETTY_NAME:-${ID:-desconhecido}}"
)

gerenciador_da_familia() {
    case "$1" in
        debian)   echo apt-get ;;
        fedora)   echo dnf ;;
        arch)     echo pacman ;;
        opensuse) echo zypper ;;
        *)        return 1 ;;
    esac
}

# Imprime por que este sistema não serve; devolve 1 se serve.
motivo_nao_suportado() {
    local raiz="${SHT_RAIZ:-}"
    if [[ ! -d "$raiz/run/systemd/system" && "${SHT_SEM_SYSTEMD:-0}" != 1 ]]; then
        echo "este sistema não usa systemd, e a ferramenta depende dele"
        return 0
    fi
    if [[ -e "$raiz/run/ostree-booted" ]] || grep -qs '^ID=steamos' "$raiz/etc/os-release" \
        || findmnt --noheadings --target /usr --output OPTIONS 2>/dev/null | tr ',' '\n' | grep -x ro >/dev/null; then
        echo "este é um sistema imutável: os programas não são instalados do jeito que a ferramenta espera"
        return 0
    fi
    return 1
}

em_conteiner() {
    [[ -e "${SHT_RAIZ:-}/run/.containerenv" || -e "${SHT_RAIZ:-}/.dockerenv" ]] && return 0
    systemd-detect-virt --container --quiet 2>/dev/null
}

# Há interface gráfica instalada? Num servidor, programas de janela só ocupam espaço.
tem_janelas() {
    compgen -G "${SHT_RAIZ:-}/usr/share/wayland-sessions/*.desktop" >/dev/null \
        || compgen -G "${SHT_RAIZ:-}/usr/share/xsessions/*.desktop" >/dev/null
}

resolver_usuario() {
    local dados
    USUARIO_ALVO="${SHT_USUARIO:-${SUDO_USER:-$(id -un)}}"
    [[ "$USUARIO_ALVO" != root ]] \
        || falhar "Rode com a sua conta comum, não como root. Para escolher outra: SHT_USUARIO=nome"
    dados=$(getent passwd "$USUARIO_ALVO") || falhar "O usuário '$USUARIO_ALVO' não existe."
    USUARIO_UID=$(cut -d: -f3 <<<"$dados")
    USUARIO_HOME=$(cut -d: -f6 <<<"$dados")
    export USUARIO_ALVO USUARIO_UID USUARIO_HOME
}

# Roda como a pessoa, nunca como root dentro da pasta pessoal dela.
como_usuario() { executar runuser -u "$USUARIO_ALVO" -- "$@"; }
