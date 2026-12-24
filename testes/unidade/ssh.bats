#!/usr/bin/env bats
load ../apoio

setup() {
    preparar; falso_systemctl; preparar_modulo ssh
    falso sshd 0 $'port 2222\nport 22022\n'
    falso fail2ban-client; falso ufw 0 'Status: active'
    export SHT_SSH_CONNECTION=''
    regra="$SHT_RAIZ/etc/fail2ban/jail.d/10-secops.local"
}

@test "sem SSH o módulo é pulado" {
    rodar
    [ "$status" -eq 10 ]
    [[ "$(cat "$SHT_MOTIVO")" == *SSH* ]]
    [ ! -e "$regra" ]
}

@test "a proteção vigia as portas reais e bloqueia pelo UFW" {
    ATIVOS=ssh.service rodar
    [ "$status" -eq 0 ]
    grep -qx 'port = 2222,22022' "$regra"
    grep -qx 'backend = systemd' "$regra"
    grep -qx 'banaction = secops-ufw' "$regra"
    grep -q 'systemctl enable fail2ban.service' "$CHAMADAS"
    grep -q 'systemctl restart fail2ban.service' "$CHAMADAS"
}

@test "configuração inválida volta à anterior e o serviço não é reiniciado" {
    mkdir -p "$(dirname "$regra")"; echo "# minha" >"$regra"
    falso fail2ban-client 255
    ATIVOS=ssh.service rodar
    [ "$status" -eq 1 ]
    [[ "$output" == *recusou* ]]
    [ "$(cat "$regra")" = "# minha" ]
    run ! grep -q 'restart fail2ban' "$CHAMADAS"
}

@test "rodar de novo sem mudança não reinicia o serviço" {
    ATIVOS=ssh.service rodar
    : >"$CHAMADAS"
    ATIVOS="ssh.service fail2ban.service" rodar
    [ "$status" -eq 0 ]
    run ! grep -q 'restart fail2ban' "$CHAMADAS"
}

@test "simulação sem root não falha por não saber a porta" {
    falso sshd 1; falso ss
    SHT_SIMULAR=1 ATIVOS=ssh.service rodar
    [ "$status" -eq 0 ]
    [ ! -e "$regra" ]
}

# Roda o bloqueio do fail2ban como ele faria, com o endereço no lugar de <ip>.
banir() {
    run bash -c "$(sed -n '/^actionban/,/^actionunban/p' "$REPO/arquivos/fail2ban/secops-ufw.conf" \
        | sed '/^actionunban/d; s/^actionban = //' | sed "s/<ip>/$1/g")"
}

@test "o bloqueio vem antes das outras regras, também no UFW antigo do Fedora" {
    falso logger
    banir 192.0.2.7
    grep -q 'ufw prepend deny from 192.0.2.7 to any' "$CHAMADAS"

    # O 0.35 não tem "prepend"; regras de IPv6 só podem entrar depois das de IPv4.
    cat >"$FALSOS/ufw" <<'F'
#!/usr/bin/env bash
echo "ufw $*" >>"$CHAMADAS"
case "$*" in
    status) echo "Status: active" ;;
    prepend*) exit 1 ;;
    "status numbered") printf '%s\n' '[ 1] 22/tcp  LIMIT IN  Anywhere' '[ 2] 80/tcp  ALLOW IN  Anywhere' '[ 3] 22/tcp (v6)  LIMIT IN  Anywhere (v6)' ;;
    "insert 1 deny from 2001:"*) exit 1 ;;
esac
F
    : >"$CHAMADAS"; banir 192.0.2.7
    [ "$status" -eq 0 ]
    grep -q 'ufw insert 1 deny from 192.0.2.7 to any' "$CHAMADAS"
    : >"$CHAMADAS"; banir 2001:db8::7
    [ "$status" -eq 0 ]
    grep -q 'ufw insert 3 deny from 2001:db8::7 to any' "$CHAMADAS"
    grep -q 'logger -t fail2ban Ban 2001:db8::7' "$CHAMADAS"
}

@test "bloqueio que não aconteceu não é anunciado" {
    falso logger; falso ufw 1
    banir 192.0.2.7
    [ "$status" -ne 0 ]
    falso ufw 0 'Status: inactive'
    banir 192.0.2.7
    [ "$status" -ne 0 ]
    run ! grep -q logger "$CHAMADAS"
}

@test "sem o UFW ligado, vale a ação de bloqueio da distro" {
    falso ufw 0 'Status: inactive'
    ATIVOS=ssh.service rodar
    [ "$status" -eq 0 ]
    [[ "$output" == *UFW* ]]
    run ! grep -q banaction "$regra"
}

@test "o que a pessoa já definiu no fail2ban continua valendo" {
    mkdir -p "$SHT_RAIZ/etc/fail2ban/jail.d"
    printf '[DEFAULT]\nignoreip = 203.0.113.7\nbantime  = 1d\n#maxretry = 9\n' >"$SHT_RAIZ/etc/fail2ban/jail.local"
    ATIVOS=ssh.service rodar
    [ "$status" -eq 0 ]
    run ! grep -qE '^(ignoreip|bantime)' "$regra"
    grep -qx 'maxretry = 5' "$regra"
    grep -qx 'findtime = 10m' "$regra"
}
