# shellcheck shell=bash
# shellcheck disable=SC2317,SC2016  # enviadas pela função remoto; o "$" do EICAR é literal
# Verificações do painel, antivírus, pendrive, scans, VPN e navegador.
# Cada função roda dentro da máquina virtual, com "set -euo pipefail", e não usa as outras.

v_painel() {
    systemctl is-active secops-coletor.service secops-avisos.service
    # Abre a tela num terminal de mentira por 12 segundos.
    timeout 40 python3 - <<'P'
import fcntl, os, pty, select, struct, sys, termios, time
pid, fd = pty.fork()
if pid == 0:
    os.environ["TERM"] = "xterm-256color"
    os.execvp("secops", ["secops"])
fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 140, 0, 0))
saida, fim = b"", time.time() + 12
while time.time() < fim:
    if select.select([fd], [], [], 0.5)[0]:
        try:
            saida += os.read(fd, 65536)
        except OSError:
            break
vivo = os.waitpid(pid, os.WNOHANG)[0] == 0
if vivo:
    os.kill(pid, 15)
texto = saida.decode("utf-8", "replace")
if not vivo or "Portas" not in texto or "Traceback" in texto:
    sys.exit(f"a tela fechou ou não desenhou: vivo={vivo} {texto[-600:]!r}")
P
}

v_portas() {
    local avisos=~/.local/state/secops/avisos.jsonl p1 p2
    ligar() { (cd /tmp && exec python3 -m http.server "$@" &>/dev/null) & }
    contar() { grep -c "Porta nova: $1/tcp" "$avisos" || true; }
    ligar 8080; p1=$!; ligar 8081 --bind 127.0.0.1; p2=$!
    sleep 40
    sudo cat /run/secops/portas.json | python3 -c '
import json, sys
p = {x["numero"]: x["alcance"] for x in json.load(sys.stdin)["portas"]}
assert (p.get(8080), p.get(8081)) == ("rede", "local"), p'
    [[ "$(contar 8080)" == 1 ]] || { cat "$avisos"; return 1; }
    kill "$p1" "$p2"; sleep 35; ligar 8080; p1=$!; sleep 35
    kill "$p1"
    [[ "$(contar 8080)" == 1 && "$(contar 8081)" == 0 ]] || { cat "$avisos"; return 1; }
}

v_admin() {
    local rc=0
    sudo /usr/local/sbin/secops-admin porta-abrir 8080/tcp;    sudo ufw status | grep -E '^8080/tcp +ALLOW'
    sudo /usr/local/sbin/secops-admin porta-bloquear 8080/tcp; sudo ufw status | grep -E '^8080/tcp +DENY'
    sudo /usr/local/sbin/secops-admin porta-padrao 8080/tcp;   ! sudo ufw status | grep '^8080' || return 1
    sudo /usr/local/sbin/secops-admin porta-bloquear 2222/tcp || rc=$?
    [[ "$rc" == 3 ]] || { echo "bloquear o SSH devolveu $rc"; return 1; }
    sudo ufw status | grep -E '^2222/tcp +LIMIT'
}

v_antivirus() {
    local fim=$((SECONDS + 420)) i
    until compgen -G '/var/lib/clamav/daily.c?d' && compgen -G '/var/lib/clamav/main.c?d'; do
        ((SECONDS < fim)) || { echo "a lista de vírus não chegou"; systemctl --no-pager status '*freshclam*' | tail -20; return 1; }
        sleep 5
    done >/dev/null
    mkdir -p ~/Downloads
    # O EICAR é um texto de teste, inofensivo; em dois pedaços para este arquivo não ser acusado.
    printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-' 'ANTIVIRUS-TEST-FILE!$H+H*' >~/Downloads/teste.com
    sudo /usr/local/sbin/secops-admin scan-rodar downloads
    for ((i = 0; i < 60; i++)); do sleep 2; [[ -e ~/Downloads/teste.com ]] || break; done
    sleep 3
    cat ~/.local/state/secops/scans/downloads.json
    [[ ! -e ~/Downloads/teste.com && -f ~/.clamtk/viruses/teste.com ]]
    grep ':/home/teste/Downloads/teste.com:' ~/.clamtk/restore
    grep 'Antivírus encontrou algo' ~/.local/state/secops/avisos.jsonl
    PYTHONPATH=/opt/secops python3 -c 'from secops import quarentena; print(quarentena.restaurar("teste.com"))'
    # Restaurado pela pessoa: a próxima verificação não pode levá-lo de novo.
    sudo /usr/local/sbin/secops-admin scan-rodar downloads; sleep 5
    for ((i = 0; i < 60; i++)); do grep -q '"situacao": "rodando"' ~/.local/state/secops/scans/downloads.json || break; sleep 2; done
    [[ -f ~/Downloads/teste.com ]]; rm ~/Downloads/teste.com ~/.local/state/secops/confiaveis.json
}

v_pendrive() {
    local disco avisos=~/.local/state/secops/avisos.jsonl i
    disco=$(lsblk -dnpo NAME,TRAN | awk '$2 == "usb" { print $1; exit }')
    [[ -n "$disco" ]] || { echo "sem pendrive na máquina virtual"; return 1; }
    sudo mkfs.ext4 -qF "$disco"
    sudo mkdir -p /run/media/teste/PENDRIVE; sudo mount "$disco" /mnt
    printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-' 'ANTIVIRUS-TEST-FILE!$H+H*' | sudo tee /mnt/ruim.com >/dev/null
    sudo chmod -R a+rX /mnt; sudo rm -rf /mnt/lost+found; sudo umount /mnt; sleep 8
    sudo mount "$disco" /run/media/teste/PENDRIVE
    for ((i = 0; i < 60; i++)); do sleep 2; ! grep -q 'Vírus em PENDRIVE' "$avisos" || break; done
    grep 'Vírus em PENDRIVE' "$avisos" || { tail -5 "$avisos"; return 1; }
    [[ -f /run/media/teste/PENDRIVE/ruim.com ]]     # no pendrive, quem decide é a pessoa
    sudo umount /run/media/teste/PENDRIVE
}

v_scans() {
    local nome i
    for nome in downloads casa integridade suid; do systemctl is-active "secops-scan-$nome.timer"; done
    sudo /usr/local/sbin/secops-admin scan-agendar suid seg 09:30
    systemctl cat secops-scan-suid.timer | grep 'OnCalendar=Mon \*-\*-\* 09:30:00'
    for nome in suid integridade; do sudo /usr/local/sbin/secops-admin scan-rodar "$nome"; done
    for nome in suid integridade; do
        for ((i = 0; i < 120; i++)); do
            sleep 2; sudo grep -E '"situacao": "(limpo|achou|incompleto)"' "/var/lib/secops/scans/$nome.json" && break
        done
        sudo cat "/var/lib/secops/scans/$nome.json"
        sudo grep -E '"situacao": "(limpo|achou)"' "/var/lib/secops/scans/$nome.json"
    done
}

# Bane de verdade um endereço de cada tipo e vê se a regra dele fica antes da que libera o SSH.
v_banir() {
    local ip primeira
    for ip in 192.0.2.7 2001:db8::7; do
        sudo fail2ban-client set sshd banip "$ip"; sleep 3
        sudo ufw status numbered
        primeira=$(sudo ufw status numbered | if [[ "$ip" == *:* ]]; then grep '(v6)\|2001'; else grep '^\['; fi | head -1)
        [[ "$primeira" == *DENY*"$ip"* ]]
        sudo fail2ban-client set sshd unbanip "$ip"; sleep 3
        ! sudo ufw status | grep -F "$ip" || return 1
    done
    grep 'Endereço bloqueado pelo fail2ban' ~/.local/state/secops/avisos.jsonl
}

# Servidor WireGuard numa rede separada, dentro da própria máquina.
v_vpn() {
    local servidor cliente
    servidor=$(wg genkey); cliente=$(wg genkey)
    sudo ip netns add vpn
    sudo ip link add vpn0 type veth peer name vpn1 netns vpn
    sudo ip addr add 10.99.0.2/24 dev vpn0; sudo ip link set vpn0 up
    sudo ip netns exec vpn bash -euc "
        ip addr add 10.99.0.1/24 dev vpn1; ip link set vpn1 up; ip link set lo up
        ip link add wg0 type wireguard
        wg set wg0 listen-port 51820 private-key <(echo '$servidor') peer '$(wg pubkey <<<"$cliente")' allowed-ips 10.98.0.2/32
        ip addr add 10.98.0.1/24 dev wg0; ip link set wg0 up"
    printf '%s\n' '[Interface]' "PrivateKey = $cliente" 'Address = 10.98.0.2/32' 'DNS = 10.98.0.1' 'PostUp = touch /tmp/invadido' \
        '[Peer]' "PublicKey = $(wg pubkey <<<"$servidor")" 'AllowedIPs = 0.0.0.0/0' 'Endpoint = 10.99.0.1:51820' \
        | sudo /usr/local/sbin/secops-admin vpn-importar wg-NL-1
    sudo /usr/local/sbin/secops-admin vpn-conectar wg-NL-1
    [[ ! -e /tmp/invadido ]]
    ip route get 1.1.1.1 | grep 'dev secops0'
    ip -6 route get 2606:4700::1111 | grep 'dev secops0'
    ping -c 2 -W 2 10.98.0.1
    resolvectl dns | grep '10\.98\.0\.1'; ! resolvectl dns | grep '9\.9\.9\.9' || return 1
    sudo /usr/local/sbin/secops-admin vpn-desligar
    ! ip route get 1.1.1.1 | grep secops0 || return 1
    resolvectl dns | grep '9\.9\.9\.9'; getent ahosts kernel.org
    # Deixa ligada para o teste da queda.
    sudo /usr/local/sbin/secops-admin vpn-conectar wg-NL-1
}
v_vpn_corta() { sudo ip netns del vpn; }
v_vpn_caiu() {
    local i
    for ((i = 0; i < 80; i++)); do
        if grep 'A VPN caiu' ~/.local/state/secops/avisos.jsonl; then
            [[ ! -e /sys/class/net/secops0 ]]; getent ahosts kernel.org; return 0
        fi
        sleep 5
    done
    sudo cat /run/secops/vpn.json; sudo wg show; return 1
}

# Servidor OpenVPN numa rede separada. Ao sumir, a internet tem de voltar e o aviso, chegar.
v_openvpn() {
    local pasta i; pasta=$(mktemp -d); cd "$pasta" || return 1
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=teste -keyout chave -out cert 2>/dev/null
    openssl dhparam -dsaparam -out dh 2048 2>/dev/null
    sudo ip netns add ovpn
    sudo ip link add ovpn0 type veth peer name ovpn1 netns ovpn
    sudo ip addr add 10.96.0.2/24 dev ovpn0; sudo ip link set ovpn0 up
    sudo ip netns exec ovpn bash -euc 'ip addr add 10.96.0.1/24 dev ovpn1; ip link set ovpn1 up; ip link set lo up'
    sudo systemd-run --quiet --collect --unit=servidor-ovpn --property=NetworkNamespacePath=/run/netns/ovpn \
        "$(command -v openvpn || echo /usr/sbin/openvpn)" --dev tun9 --server 10.97.0.0 255.255.255.0 --topology subnet --port 1194 --proto udp \
        --ca "$pasta/cert" --cert "$pasta/cert" --key "$pasta/chave" --dh "$pasta/dh" --duplicate-cn \
        --keepalive 10 60 --push 'dhcp-option DNS 10.97.0.1'
    { printf '%s\n' client 'dev tun' 'proto udp' 'remote 10.96.0.1 1194' persist-tun 'up /tmp/invadido.sh'
      echo '<ca>'; cat cert; echo '</ca>'; echo '<cert>'; cat cert; echo '</cert>'; echo '<key>'; cat chave; echo '</key>'
    } | sudo /usr/local/sbin/secops-admin vpn-importar DE-9
    sudo /usr/local/sbin/secops-admin vpn-conectar DE-9
    # O OpenVPN supõe um servidor além do roteador e cria uma rota por ali; este está na própria máquina.
    sudo ip route del 10.96.0.1 || true
    ip route get 1.1.1.1 | grep 'dev secops1'
    ping -c 2 -W 2 10.97.0.1
    resolvectl dns | grep '10\.97\.0\.1'
    sudo systemctl kill -s KILL servidor-ovpn; sudo ip netns del ovpn
    for ((i = 0; i < 60; i++)); do
        if grep 'DE-9: os sites voltaram' ~/.local/state/secops/avisos.jsonl; then
            [[ ! -e /sys/class/net/secops1 ]]; getent ahosts kernel.org; return 0
        fi
        sleep 5
    done
    sudo cat /run/secops/vpn.json; systemctl status secops-openvpn --no-pager; return 1
}

v_brave() {
    command -v brave-browser || command -v brave || command -v brave-browser-stable
    python3 -m json.tool /etc/brave/policies/managed/10-secops.json
}

v_reinstalar() {
    local antes depois
    antes=$(sudo git -C /etc rev-parse HEAD)
    (cd ~/toolkit && ./install.sh --yes) >/tmp/segunda 2>&1 || { tail -30 /tmp/segunda; return 1; }
    depois=$(sudo git -C /etc rev-parse HEAD)
    [[ "$antes" == "$depois" ]] || { sudo git -C /etc diff --stat "$antes" "$depois"; return 1; }
}

v_sem_painel() {
    local unidade
    for unidade in secops-coletor secops-avisos secops-vpn secops-scan-suid.timer; do
        ! systemctl cat "$unidade" &>/dev/null || { echo "sobrou $unidade"; return 1; }
    done
    [[ ! -e /opt/secops && ! -e /usr/local/bin/secops ]]
}
