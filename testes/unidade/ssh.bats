#!/usr/bin/env bats
load ../apoio

setup() {
    preparar; falso_systemctl; preparar_modulo ssh
    falso sshd 0 $'port 2222\nport 22022\n'
    falso fail2ban-client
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
