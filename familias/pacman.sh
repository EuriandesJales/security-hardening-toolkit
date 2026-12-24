# shellcheck shell=bash
# Família Arch: CachyOS, Manjaro, EndeavourOS…
# Atualizar só a base (pacman -Sy) e instalar causa atualização parcial, que o
# Arch não suporta e pode quebrar programas. Por isso a base nunca é tocada aqui.
familia_atualizar()  { :; }
familia_disponivel() { pacman -Si "$1" &>/dev/null; }
familia_instalado()  { pacman -Q "$1" &>/dev/null; }
_esperar_pacman() {
    local trava="${SHT_RAIZ:-}/var/lib/pacman/db.lck" vezes=0
    while [[ -e "$trava" ]]; do
        if ((++vezes > 60)); then
            erro "Há outro programa instalando ou atualizando. Se não houver nenhum aberto, sobrou uma trava antiga:"
            erro "  sudo rm /var/lib/pacman/db.lck"
            return 1
        fi
        sleep 2
    done
}
familia_instalar() {
    simulando || _esperar_pacman || return 1
    executar pacman -S --noconfirm --needed "$@" && return 0
    erro "O pacman não conseguiu instalar: $*"
    erro "Quase sempre é o sistema desatualizado. Rode 'sudo pacman -Syu' e tente de novo."
    return 1
}

# Só estes programas podem vir do AUR, que é mantido pela comunidade e não pelo Arch.
familia_instalar_da_comunidade() {
    local ajudante
    case "$1" in brave-bin|chkrootkit) ;; *) return 1 ;; esac
    ajudante=$(command -v paru || command -v yay) || return 1
    aviso "'$1' vem do AUR, mantido pela comunidade. Vou usar o $(basename "$ajudante")."
    # O ajudante recusa rodar como root e pede o sudo por conta própria.
    como_usuario env HOME="$USUARIO_HOME" USER="$USUARIO_ALVO" "$ajudante" -S --noconfirm --needed "$1"
}
