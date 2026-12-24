#!/usr/bin/env bats
load ../apoio

setup() {
    preparar
    falso_systemctl
    # ufw de mentira: REGRAS responde "show added"; LIGADO responde "status".
    cat >"$FALSOS/ufw" <<'F'
#!/usr/bin/env bash
case "$*" in
    "show added") printf '%s\n' "$REGRAS" ;;
    status*)      echo "Status: ${LIGADO:-inactive}" ;;
    *)            echo "ufw $*" >>"$CHAMADAS"
                  [[ "$*" == "--force enable" && -n "${UFW_FALHA:-}" ]] && exit 1 ;;
esac
exit 0
F
    chmod +x "$FALSOS/ufw"
    falso sshd 0 $'port 2222\nport 22022\naddressfamily any\n'
    falso ip 1
    export REGRAS='' LIGADO='' SHT_SSH_CONNECTION=''
    preparar_modulo firewall
}

@test "libera as portas reais do SSH antes de ligar o firewall" {
    ATIVOS=ssh.service rodar
    [ "$status" -eq 0 ]
    [ "$(linha 'ufw limit 2222/tcp')" -lt "$(linha 'ufw --force enable')" ]
    [ "$(linha 'ufw limit 22022/tcp')" -lt "$(linha 'ufw --force enable')" ]
    run ! grep -q 'ufw limit 22/tcp' "$CHAMADAS"
}

@test "a porta da conexão atual entra mesmo se o sshd não listar" {
    SHT_SSH_CONNECTION="1.1.1.1 5 2.2.2.2 2200" rodar
    grep -q 'ufw limit 2200/tcp' "$CHAMADAS"
}

@test "SSH por socket: usa a porta do socket ativo" {
    falso sshd 1
    ATIVOS=ssh.socket ESCUTA='Listen=[::]:2022 (Stream)' rodar
    grep -q 'ufw limit 2022/tcp' "$CHAMADAS"
}

@test "sshd não responde: usa as portas em que ele está escutando" {
    falso sshd 1
    falso ss 0 $'LISTEN 0 128 0.0.0.0:2022 0.0.0.0:* users:(("sshd",pid=1,fd=3))\nLISTEN 0 128 0.0.0.0:80 0.0.0.0:* users:(("nginx",pid=2,fd=3))\n'
    ATIVOS=sshd.service rodar
    grep -q 'ufw limit 2022/tcp' "$CHAMADAS"
    run ! grep -q 'ufw limit 80/tcp' "$CHAMADAS"
}

@test "SSH ativo sem porta descoberta: falha sem mexer no firewall" {
    falso sshd 1; falso ss
    ATIVOS="sshd.service firewalld.service" rodar
    [ "$status" -ne 0 ]
    run ! grep -qE '^(ufw|systemctl)' "$CHAMADAS"
}

@test "sem SSH nenhuma porta é aberta" {
    rodar
    [ "$status" -eq 0 ]
    grep -q 'ufw default deny incoming' "$CHAMADAS"
    run ! grep -qE 'ufw (limit|allow)' "$CHAMADAS"
}

@test "regra que a pessoa já tem para o SSH não é ampliada" {
    falso sshd 0 $'port 2222\n'
    REGRAS=$'Added user rules (see \'ufw status\' for running firewall):\nufw allow from 192.168.0.0/24 to any port 2222'
    ATIVOS=ssh.service rodar
    [ "$status" -eq 0 ]
    run ! grep -q 'ufw limit' "$CHAMADAS"
}

@test "regra restrita e instalação por SSH: libera também o endereço atual" {
    falso sshd 0 $'port 2222\n'
    REGRAS='ufw allow from 192.168.0.0/24 to any port 2222'
    ATIVOS=ssh.service SHT_SSH_CONNECTION="10.0.0.9 5 10.0.0.1 2222" rodar
    grep -q 'ufw prepend limit from 10.0.0.9 to any port 2222 proto tcp' "$CHAMADAS"
}

@test "firewall já ligado mantém as escolhas de saída e encaminhamento" {
    LIGADO=active rodar
    grep -q 'ufw default deny incoming' "$CHAMADAS"
    run ! grep -qE 'default (allow outgoing|deny routed)' "$CHAMADAS"
}

@test "firewalld é desligado só depois das regras prontas" {
    ATIVOS="firewalld.service ssh.service" rodar
    [ "$(linha 'ufw limit 2222/tcp')" -lt "$(linha 'systemctl mask firewalld')" ]
    [ "$(linha 'systemctl mask firewalld')" -lt "$(linha 'ufw --force enable')" ]
}

@test "se o UFW não ligar, o firewalld volta" {
    UFW_FALHA=1 ATIVOS=firewalld.service rodar
    [ "$status" -ne 0 ]
    [ "$(linha 'ufw --force enable')" -lt "$(linha 'systemctl unmask firewalld')" ]
    grep -q 'systemctl enable --now firewalld' "$CHAMADAS"
}

@test "sem firewalld, falha do UFW não liga o firewalld" {
    UFW_FALHA=1 rodar
    [ "$status" -ne 0 ]
    run ! grep -q firewalld "$CHAMADAS"
}

@test "regras de máquina virtual só com a rede virbr0" {
    rodar
    run ! grep -q '^ufw.*virbr0' "$CHAMADAS"
    falso ip 0
    rodar
    grep -q 'ufw allow in on virbr0 to any port 67 proto udp' "$CHAMADAS"
}

@test "simulação sem root explica que a porta será descoberta depois" {
    SHT_SIMULAR=1 ATIVOS=ssh.service rodar
    [ "$status" -eq 0 ]
    [[ "$output" == *"porta do SSH"* ]]
    run ! grep -qE '^(ufw|systemctl)' "$CHAMADAS"
}

@test "kernel atualizado sem reiniciar: explica e não mexe em nada" {
    mkdir -p "$SHT_RAIZ/usr/lib/modules/7.2.0"
    falso uname 0 7.1.0
    ATIVOS=firewalld.service rodar
    [ "$status" -ne 0 ]
    [[ "$output" == *"Reinicie"* ]]
    run ! grep -qE '^(ufw|systemctl)' "$CHAMADAS"

    mkdir -p "$SHT_RAIZ/usr/lib/modules/7.1.0"
    rodar
    [ "$status" -eq 0 ]
}

@test "a janela do firewall só entra onde há interface gráfica" {
    rodar
    run ! grep -q gufw "$CHAMADAS"
    com_janelas
    rodar
    grep -q gufw "$CHAMADAS"
}

@test "o firewall é conferido a cada boot" {
    rodar
    [ -x "$SHT_RAIZ/usr/local/sbin/secops-firewall" ]
    grep -q '^After=ufw.service' "$SHT_RAIZ/etc/systemd/system/secops-firewall.service"
    grep -q 'systemctl enable secops-firewall.service' "$CHAMADAS"
}

@test "iptables antigo: os módulos do kernel são carregados antes do UFW" {
    falso iptables 0 'iptables v1.8.13 (legacy)'
    falso modinfo
    rodar
    grep -qx ip6table_filter "$SHT_RAIZ/etc/modules-load.d/secops-ufw.conf"
    grep -qx iptable_filter "$SHT_RAIZ/etc/modules-load.d/secops-ufw.conf"
}

@test "iptables sobre nftables, ou kernel sem esses módulos: nada a carregar" {
    falso iptables 0 'iptables v1.8.11 (nf_tables)'; falso modinfo
    rodar
    [ ! -e "$SHT_RAIZ/etc/modules-load.d/secops-ufw.conf" ]
    falso iptables 0 'iptables v1.8.13 (legacy)'; falso modinfo 1
    rodar
    [ "$status" -eq 0 ]
    [ ! -e "$SHT_RAIZ/etc/modules-load.d/secops-ufw.conf" ]
}

@test "o firewalld não volta se outro programa o instalar depois" {
    FAMILIA=fedora rodar
    grep -q 'systemctl mask firewalld' "$CHAMADAS"
    : >"$CHAMADAS"
    FAMILIA=debian rodar
    run ! grep -q firewalld "$CHAMADAS"
}

@test "a porta 22 que o pacote do Fedora abre sozinho é fechada" {
    falso rpm 1; falso dnf 0 ufw
    REGRAS=$'ufw allow SSH\nufw allow from 224.0.0.251 app mDNS' FAMILIA=fedora ATIVOS=ssh.service rodar
    [ "$status" -eq 0 ]
    [ "$(linha 'ufw delete allow SSH')" -lt "$(linha 'ufw --force enable')" ]
    grep -q 'ufw limit 2222/tcp' "$CHAMADAS"
}

@test "UFW que já estava instalado: a regra SSH é da pessoa e fica" {
    REGRAS='ufw allow SSH' FAMILIA=fedora ATIVOS=ssh.service rodar
    run ! grep -q 'ufw delete' "$CHAMADAS"
}

@test "OpenSSH novo escreve Port com maiúscula" {
    falso sshd 0 $'Port 2222\nAddressFamily any\n'; falso ss
    ATIVOS=ssh.service rodar
    grep -q 'ufw limit 2222/tcp' "$CHAMADAS"
}

@test "regra que não libera a entrada do SSH pela rede não conta como liberação" {
    falso sshd 0 $'port 22\n'
    local regra
    for regra in 'ufw allow out 22/tcp' 'ufw route allow proto tcp from any to any port 22' \
                 "ufw allow 80/tcp comment 'antiga 22 agora'" 'ufw allow 22/udp' 'ufw allow from any to any port 22 proto udp'; do
        : >"$CHAMADAS"
        REGRAS="$regra" ATIVOS=ssh.service rodar
        grep -q 'ufw limit 22/tcp' "$CHAMADAS" || { echo "aceitou: $regra"; false; }
    done
}

@test "regra só para uma interface: fica, e o endereço atual também entra" {
    falso sshd 0 $'port 22\n'
    REGRAS='ufw allow in on tailscale0 to any port 22' ATIVOS=ssh.service SHT_SSH_CONNECTION='10.0.0.9 5 10.0.0.1 22' rodar
    run ! grep -q 'ufw limit 22/tcp' "$CHAMADAS"
    grep -q 'ufw prepend limit from 10.0.0.9 to any port 22 proto tcp' "$CHAMADAS"
}

@test "liberações comuns são reconhecidas" {
    falso sshd 0 $'port 22\n'
    local regra
    for regra in 'ufw allow 22' 'ufw allow 22/tcp' 'ufw limit OpenSSH' "ufw limit 22/tcp comment 'SSH'" 'ufw allow in 22/tcp' \
                 'ufw allow 22,80/tcp' 'ufw allow from any to any port 22 proto tcp' 'ufw allow to any port 22'; do
        : >"$CHAMADAS"
        REGRAS="$regra" ATIVOS=ssh.service rodar
        run ! grep -q 'ufw limit' "$CHAMADAS" || { echo "não reconheceu: $regra"; false; }
    done
}

@test "SSH que a pessoa bloqueou continua bloqueado, menos para a conexão atual" {
    falso sshd 0 $'port 2222\n'
    export REGRAS='ufw deny 2222/tcp' ATIVOS=ssh.service
    rodar
    [ "$status" -eq 0 ]
    [[ "$output" == *"bloqueou"* ]]
    run ! grep -q 'ufw limit' "$CHAMADAS"
    SHT_SSH_CONNECTION='10.0.0.9 5 10.0.0.1 2222' rodar
    grep -q 'ufw prepend limit from 10.0.0.9 to any port 2222 proto tcp' "$CHAMADAS"
    run ! grep -q 'ufw limit 2222' "$CHAMADAS"
}
