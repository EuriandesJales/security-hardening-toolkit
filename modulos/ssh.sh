# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="fail2ban: bloqueia quem erra a senha do SSH várias vezes (só se houver SSH)"
MODULO_PADRAO=automatico

instalar_modulo() {
    local regra=/etc/fail2ban/jail.d/10-secops.local portas copia

    ssh_ativo || pular "este computador não aceita conexões SSH"
    if ! portas=$(portas_ssh); then
        simulando || falhar "O SSH está ativo, mas não descobri em qual porta."
        portas='(descoberta na instalação)'
    fi

    instalar_pacotes fail2ban python-systemd
    gravar_arquivo /etc/fail2ban/action.d/secops-ufw.conf \
        <"$_RAIZ_PROJETO/arquivos/fail2ban/secops-ufw.conf"
    copia=$(copia_de_seguranca "$regra")
    gravar_arquivo "$regra" <<FIM
# Gerado pelo security-hardening-toolkit
[DEFAULT]
backend = systemd
banaction = secops-ufw
bantime = 1h
findtime = 10m
maxretry = 5
ignoreip = 127.0.0.1/8 ::1

[sshd]
enabled = true
port = $(paste -sd, <<<"$portas")
FIM

    if ! executar fail2ban-client -t >/dev/null; then
        restaurar_copia "$copia" "$regra"
        falhar "O fail2ban recusou a configuração; a anterior foi mantida. Confira com: sudo fail2ban-client -t"
    fi
    executar systemctl enable fail2ban.service
    if [[ "$ARQUIVO_MUDOU" == 1 ]] || ! systemctl is-active --quiet fail2ban.service; then
        executar systemctl restart fail2ban.service
    fi
    feito "fail2ban vigiando o SSH."
}
