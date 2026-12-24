# shellcheck shell=bash
# Família Fedora. O dnf já espera sozinho quando outro programa está instalando algo.
familia_atualizar()  { executar dnf -q makecache; }
familia_disponivel() { [[ -n "$(dnf -q repoquery --queryformat '%{name}\n' "$1" 2>/dev/null)" ]]; }
familia_instalado()  { rpm -q "$1" &>/dev/null; }
familia_instalar()   { executar dnf install -y "$@"; }
