# shellcheck shell=bash
# Família Arch: CachyOS, Manjaro, EndeavourOS…
# Atualizar só a base (pacman -Sy) e instalar causa atualização parcial, que o
# Arch não suporta e pode quebrar programas. Por isso a base nunca é tocada aqui.
familia_atualizar()  { :; }
familia_disponivel() { pacman -Si "$1" &>/dev/null; }
familia_instalado()  { pacman -Q "$1" &>/dev/null; }
familia_instalar() {
    executar pacman -S --noconfirm --needed "$@" && return 0
    erro "O pacman não conseguiu instalar: $*"
    erro "Quase sempre é o sistema desatualizado. Rode 'sudo pacman -Syu' e tente de novo."
    return 1
}
