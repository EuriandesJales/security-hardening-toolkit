#!/usr/bin/env bats
load ../apoio

setup() {
    preparar; falso_systemctl; preparar_modulo dns
    falso sleep; falso nmcli
    # Rede de mentira. SEM_REDE: nunca resolve. QUEBRA: para de resolver com a configuração nova.
    cat >"$FALSOS/getent" <<'F'
#!/usr/bin/env bash
[[ -z "${SEM_REDE:-}" ]] || exit 2
[[ -n "${QUEBRA:-}" && -e "$SHT_RAIZ/etc/systemd/resolved.conf.d/10-secops-dns.conf" ]] && exit 2
echo "192.0.2.1 STREAM $2"
F
    chmod +x "$FALSOS/getent"
    mkdir -p "$SHT_RAIZ/etc"
    resolv="$SHT_RAIZ/etc/resolv.conf"
    conf="$SHT_RAIZ/etc/systemd/resolved.conf.d/10-secops-dns.conf"
    echo 'nameserver 192.168.0.1' >"$resolv"
    STUB=/run/systemd/resolve/stub-resolv.conf
}

@test "caminho normal: grava e aponta o resolv.conf para o systemd-resolved" {
    ATIVOS=NetworkManager.service rodar
    [ "$status" -eq 0 ]
    [ "$(readlink "$resolv")" = "$STUB" ]
    grep -qx 'DNSOverTLS=opportunistic' "$conf"
    grep -qx 'dns=systemd-resolved' "$SHT_RAIZ/etc/NetworkManager/conf.d/20-secops-dns.conf"
    [ "$(linha 'systemctl restart systemd-resolved')" -lt "$(linha 'nmcli general reload')" ]
}

@test "sem internet antes de começar: pulado e nada muda" {
    SEM_REDE=1 rodar
    [ "$status" -eq 10 ]
    [ "$(cat "$resolv")" = 'nameserver 192.168.0.1' ]
    [ ! -e "$conf" ]
}

@test "se parar de resolver, o arquivo comum volta como era" {
    QUEBRA=1 rodar
    [ "$status" -eq 1 ]
    [ ! -L "$resolv" ]
    [ "$(cat "$resolv")" = 'nameserver 192.168.0.1' ]
    [ ! -e "$conf" ]
    [ ! -e "$SHT_RAIZ/etc/NetworkManager/conf.d/20-secops-dns.conf" ]
}

@test "se parar de resolver, o link anterior volta como era" {
    ln -sf /run/NetworkManager/resolv.conf "$resolv"
    QUEBRA=1 rodar
    [ "$status" -eq 1 ]
    [ "$(readlink "$resolv")" = /run/NetworkManager/resolv.conf ]
}

@test "systemd-resolved desligado antes volta a ficar desligado" {
    QUEBRA=1 rodar
    grep -q 'systemctl disable --now systemd-resolved' "$CHAMADAS"
    : >"$CHAMADAS"
    QUEBRA=1 ATIVOS=systemd-resolved.service rodar
    run ! grep -q 'systemctl disable --now systemd-resolved' "$CHAMADAS"
}

@test "resolv.conf protegido contra escrita: volta tudo e explica" {
    falso ln 1
    rodar
    [ "$status" -eq 1 ]
    [[ "$output" == *"chattr -i"* ]]
    [ "$(cat "$resolv")" = 'nameserver 192.168.0.1' ]
    [ ! -e "$conf" ]
}

@test "openSUSE: a política do netconfig é desligada, e volta na falha" {
    nc="$SHT_RAIZ/etc/sysconfig/network/config"
    mkdir -p "$(dirname "$nc")"; printf 'A="1"\nNETCONFIG_DNS_POLICY="auto"\n' >"$nc"
    QUEBRA=1 rodar
    grep -qx 'NETCONFIG_DNS_POLICY="auto"' "$nc"
    rodar
    [ "$status" -eq 0 ]
    grep -qx 'NETCONFIG_DNS_POLICY=""' "$nc"
    grep -qx 'A="1"' "$nc"
}

@test "DNS que a pessoa já escolheu no systemd-resolved é respeitado" {
    mkdir -p "$SHT_RAIZ/etc/systemd"; printf '[Resolve]\nDNS=10.0.0.2\n' >"$SHT_RAIZ/etc/systemd/resolved.conf"
    rodar
    [ "$status" -eq 10 ]
    [ ! -e "$conf" ]
}

@test "servidor de DNS local (Pi-hole, unbound) é respeitado" {
    echo 'nameserver 127.0.0.1' >"$resolv"
    rodar
    [ "$status" -eq 10 ]
    [ "$(cat "$resolv")" = 'nameserver 127.0.0.1' ]
}

@test "rodar de novo não reinicia nada" {
    rodar
    : >"$CHAMADAS"
    ATIVOS=systemd-resolved.service rodar
    [ "$status" -eq 0 ]
    run ! grep -q 'restart' "$CHAMADAS"
}

@test "em contêiner é pulado" {
    mkdir -p "$SHT_RAIZ/run"; touch "$SHT_RAIZ/run/.containerenv"
    rodar
    [ "$status" -eq 10 ]
}

@test "simulação não altera nada" {
    SHT_SIMULAR=1 SEM_REDE=1 rodar
    [ "$status" -eq 0 ]
    [[ "$output" != *"em uso"* ]]
    [ ! -L "$resolv" ]
    [ ! -e "$conf" ]
}

@test "DNS escolhido na tela de rede é mantido" {
    cat >"$FALSOS/nmcli" <<'F'
#!/usr/bin/env bash
case "$*" in
    *"show --active") printf 'id-1:802-3-ethernet\nid-2:wireguard\n' ;;
    *id-1) printf '%s\n' "$DNS_DA_REDE" ;;
    *id-2) echo 10.2.0.1 ;;
esac
F
    chmod +x "$FALSOS/nmcli"
    DNS_DA_REDE=1.1.1.1 rodar
    [ "$status" -eq 10 ]
    [[ "$(cat "$SHT_MOTIVO")" == *"DNS"* ]]
    [ ! -e "$conf" ]
    DNS_DA_REDE='' rodar          # o DNS de uma VPN não é escolha para a rede toda
    [ "$status" -eq 0 ]
}
