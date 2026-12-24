# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="fail2ban: bloqueia quem erra a senha do SSH várias vezes (só se houver SSH)"
MODULO_PADRAO=automatico

_REGRA=/etc/fail2ban/jail.d/10-secops.local

# Imprime "chave = valor", a não ser que a pessoa já tenha escolhido: o nosso arquivo valeria mais que o dela.
_padrao() {
    local arquivo raiz="${SHT_RAIZ:-}"
    for arquivo in "$raiz"/etc/fail2ban/jail.local "$raiz"/etc/fail2ban/jail.d/*.local; do
        [[ "$arquivo" != "$raiz$_REGRA" ]] || continue
        if grep -qsE "^[[:space:]]*$1[[:space:]]*=" "$arquivo"; then return 0; fi
    done
    echo "$1 = $2"
}

instalar_modulo() {
    local regra="$_REGRA" portas copia bloqueio=secops-ufw

    ssh_ativo || pular "este computador não aceita conexões SSH"
    if ! portas=$(portas_ssh); then
        simulando || falhar "O SSH está ativo, mas não descobri em qual porta."
        portas='(descoberta na instalação)'
    fi

    instalar_pacotes fail2ban python-systemd
    gravar_arquivo /etc/fail2ban/action.d/secops-ufw.conf \
        <"$_RAIZ_PROJETO/arquivos/fail2ban/secops-ufw.conf"
    if ! simulando && ! LC_ALL=C ufw status 2>/dev/null | grep '^Status: active' >/dev/null; then
        aviso "O UFW não está ligado: o fail2ban vai bloquear do jeito padrão da sua distro."
        bloqueio=''
    fi
    copia=$(copia_de_seguranca "$regra")
    gravar_arquivo "$regra" < <(
        echo "# Gerado pelo security-hardening-toolkit"
        echo "[DEFAULT]"
        _padrao backend systemd
        if [[ -n "$bloqueio" ]]; then _padrao banaction "$bloqueio"; fi
        _padrao bantime 1h
        _padrao findtime 10m
        _padrao maxretry 5
        _padrao ignoreip "127.0.0.1/8 ::1"
        printf '\n[sshd]\nenabled = true\nport = %s\n' "$(paste -sd, <<<"$portas")"
    )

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
