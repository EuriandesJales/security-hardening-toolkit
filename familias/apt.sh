# shellcheck shell=bash
# Família Debian: Ubuntu, Mint, Pop!_OS, Zorin, Kali…
_apt() { executar env DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=120 "$@"; }
familia_atualizar()  { _apt update -qq; }
familia_disponivel() { apt-cache show "$1" 2>/dev/null | grep '^Package:' >/dev/null; }
familia_instalado()  { dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep ' installed$' >/dev/null; }
familia_instalar() {
    # O etckeeper recomenda o cron, que recomenda um servidor de e-mail (exim4).
    if [[ "$*" == etckeeper ]]; then set -- --no-install-recommends "$@"; fi
    _apt install -y "$@"
}
