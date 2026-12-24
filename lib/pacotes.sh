# shellcheck shell=bash
# Instala por nome lógico; cada família traduz para o nome real do pacote.

_RAIZ_PROJETO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

carregar_familia() {
    local arquivo
    case "$1" in
        debian)   arquivo=apt ;;
        fedora)   arquivo=dnf ;;
        arch)     arquivo=pacman ;;
        opensuse) arquivo=zypper ;;
        *)        falhar "Família desconhecida: $1" ;;
    esac
    export FAMILIA="$1"
    # shellcheck source=/dev/null
    . "$_RAIZ_PROJETO/familias/$arquivo.sh"
}

# Imprime o nome do pacote nesta família; devolve 1 se ela não o tem.
nome_pacote() {
    case "$1:$FAMILIA" in
        gnupg:fedora)                  echo gnupg2 ;;
        gnupg:opensuse)                echo gpg2 ;;
        git:fedora|git:opensuse)       echo git-core ;;
        python-systemd:arch)           echo python-systemd ;;
        python-systemd:opensuse)       echo python313-systemd ;;
        python-systemd:*)              echo python3-systemd ;;
        resolved:arch)                 echo systemd ;;
        resolved:*)                    echo systemd-resolved ;;
        etckeeper-integracao:fedora)   echo etckeeper-dnf ;;
        etckeeper-integracao:opensuse) echo etckeeper-zypp-plugin ;;
        firejail-perfis:debian)        echo firejail-profiles ;;
        apparmor:arch)                 echo apparmor ;;
        etckeeper-integracao:*|firejail-perfis:*|apparmor:*) return 1 ;;
        *)                             echo "$1" ;;
    esac
}

# instalar_pacotes [--opcional] NOME...
instalar_pacotes() {
    local opcional=0 logico nome
    if [[ "$1" == --opcional ]]; then opcional=1; shift; fi
    for logico in "$@"; do
        if ! nome=$(nome_pacote "$logico"); then
            ((opcional)) && continue
            falhar "O pacote '$logico' não existe na família $FAMILIA."
        fi
        if familia_instalado "$nome"; then log "$nome já instalado"; continue; fi
        # Na simulação a lista de pacotes pode nem ter sido baixada: não dá para afirmar que falta.
        if ! simulando && ! familia_disponivel "$nome"; then
            ((opcional)) || falhar "O pacote '$nome' não está nos repositórios deste sistema."
            aviso "'$nome' não está nos repositórios deste sistema; sigo sem ele."
            continue
        fi
        if familia_instalar "$nome"; then
            simulando || log "$nome instalado"
        elif ((opcional)); then
            aviso "Não consegui instalar '$nome'; sigo sem ele."
        else
            falhar "Não consegui instalar '$nome'."
        fi
    done
}
