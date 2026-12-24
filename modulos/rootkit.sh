# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="Procura rootkits toda semana, com rkhunter e chkrootkit, onde existirem"
MODULO_PADRAO=ligado

_configurar_rkhunter() {
    local conf=/etc/rkhunter.conf.local raiz="${SHT_RAIZ:-}" gerente=NONE copia item
    if [[ -f "$raiz$conf" ]] && ! grep -qE 'security-hardening-toolkit|03-host-hardening' "$raiz$conf"; then
        log "$conf já tem escolhas suas; mantido."
        return 0
    fi
    # Conferir pelo gerenciador de pacotes evita aviso falso a cada atualização.
    case "$FAMILIA" in debian) gerente=DPKG ;; fedora|opensuse) gerente=RPM ;; esac
    copia=$(copia_de_seguranca "$conf")
    gravar_arquivo "$conf" < <(
        echo "# Gerado pelo security-hardening-toolkit"
        echo "PKGMGR=$gerente"
        # O rkhunter recusa caminhos que não existem.
        if [[ -d "$raiz/etc/.git" ]]; then echo "ALLOWHIDDENDIR=/etc/.git"; fi
        for item in /etc/.gitignore /etc/.etckeeper; do if [[ -f "$raiz$item" ]]; then echo "ALLOWHIDDENFILE=$item"; fi; done
        for item in /usr/bin/egrep /usr/bin/fgrep /usr/bin/ldd; do if [[ -f "$raiz$item" ]]; then echo "SCRIPTWHITELIST=$item"; fi; done
    )
    if ! executar rkhunter --config-check >/dev/null; then
        restaurar_copia "$copia" "$conf"
        aviso "O rkhunter recusou meus ajustes; ele fica com a configuração original."
    fi
    if [[ "$FAMILIA" == arch ]]; then
        gravar_arquivo /etc/pacman.d/hooks/secops-rkhunter.hook <<'FIM'
# Gerado pelo security-hardening-toolkit: sem isto, toda atualização pareceria suspeita.
[Trigger]
Operation = Install
Operation = Upgrade
Operation = Remove
Type = Package
Target = *

[Action]
Description = Atualizando a referência do rkhunter...
When = PostTransaction
Exec = /usr/bin/rkhunter --propupd --nocolors
FIM
    fi
    if [[ ! -s "$raiz/var/lib/rkhunter/db/rkhunter.dat" ]]; then
        executar rkhunter --propupd --nocolors >/dev/null || aviso "O rkhunter não criou a referência inicial."
    fi
}

instalar_modulo() {
    local achou=0
    instalar_codigo_secops
    instalar_pacotes --opcional rkhunter chkrootkit
    if simulando || command -v rkhunter &>/dev/null; then
        _configurar_rkhunter
        instalar_scan rkhunter "rootkits, com o rkhunter" "Wed *-*-* 12:30:00"
        achou=1
    fi
    if simulando || command -v chkrootkit &>/dev/null; then
        instalar_scan chkrootkit "rootkits, com o chkrootkit" "Thu *-*-* 12:30:00"
        achou=1
    fi
    ((achou)) || pular "esta distro não oferece rkhunter nem chkrootkit"
}
