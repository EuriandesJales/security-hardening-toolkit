# shellcheck shell=bash
# Família openSUSE. Em conflito, o modo não interativo responde "não" e falha,
# em vez de trocar ou remover pacotes sem a pessoa ver.
_zypper() { executar env ZYPP_LOCK_TIMEOUT=120 zypper --non-interactive "$@"; }
familia_atualizar() {
    _zypper refresh || aviso "Não consegui atualizar a lista de pacotes; sigo com a que existe."
    if grep -qs tumbleweed /etc/os-release; then
        aviso "No Tumbleweed, o ideal é rodar 'sudo zypper dup' e reiniciar antes de instalar."
    fi
}
familia_disponivel() {
    local rc=0
    env ZYPP_LOCK_TIMEOUT=120 zypper --non-interactive --quiet --no-refresh search --match-exact "$1" &>/dev/null || rc=$?
    if [[ $rc -eq 7 ]]; then falhar "Há outro programa instalando ou atualizando. Espere ele terminar e rode de novo."; fi
    return "$rc"
}
familia_instalado()  { rpm -q "$1" &>/dev/null; }
familia_instalar()   { _zypper install --auto-agree-with-licenses "$@"; }
