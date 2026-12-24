#!/usr/bin/env bash
# Instala tudo numa máquina virtual descartável, confere cada parte, reinicia e desfaz.
# uso: testes/vm.sh [--baixar] debian|fedora|arch|opensuse
#   --baixar  só baixa e confere a imagem
#   SHT_SO=A,B   instala só esses módulos, e confere só firewall, SSH, kernel e DNS
#   SHT_MANTER=1 deixa a máquina ligada até Ctrl+C e mostra como entrar nela
# Precisa de /dev/kvm, qemu, xorriso e 2,5 GB de memória livres. Rode no máximo duas de cada vez.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

so_baixar=0
if [[ "${1:-}" == --baixar ]]; then so_baixar=1; shift; fi
nome="${1:-}"
case "$nome" in
    debian)   pasta=https://cloud.debian.org/images/cloud/trixie/latest
              imagem=debian-13-genericcloud-amd64.qcow2 somas=SHA512SUMS ;;
    fedora)   pasta=https://dl.fedoraproject.org/pub/fedora/linux/releases/45/Cloud/x86_64/images
              imagem=Fedora-Cloud-Base-Generic-45-1.4.x86_64.qcow2 somas=Fedora-Cloud-45-1.4-x86_64-CHECKSUM ;;
    arch)     pasta=https://geo.mirror.pkgbuild.com/images/latest
              imagem=Arch-Linux-x86_64-cloudimg.qcow2 somas=$imagem.SHA256 ;;
    opensuse) pasta=https://download.opensuse.org/tumbleweed/appliances
              imagem=openSUSE-Tumbleweed-Minimal-VM.x86_64-Cloud.qcow2 somas=$imagem.sha256 ;;
    *)        echo "uso: testes/vm.sh [--baixar] debian|fedora|arch|opensuse" >&2; exit 2 ;;
esac
for programa in qemu-system-x86_64 qemu-img xorriso curl ssh ssh-keygen; do
    command -v "$programa" >/dev/null || { echo "Falta o programa $programa." >&2; exit 2; }
done
[[ -w /dev/kvm ]] || { echo "Sem acesso a /dev/kvm." >&2; exit 2; }

guardadas="${XDG_CACHE_HOME:-$HOME/.cache}/sht-testes"
base="$guardadas/$imagem"
mkdir -p "$guardadas"

# ---------------------------------------------------------------- imagem
confere() {
    local soma; soma=$(<"$1.soma")
    case ${#soma} in
        64)  sha256sum --check --status <<<"$soma  $2" ;;
        128) sha512sum --check --status <<<"$soma  $2" ;;
        *)   return 1 ;;
    esac
}
if [[ ! -f "$base" ]]; then
    lista=$(curl -fsSL --retry 3 "$pasta/$somas")
    # Várias imagens na lista: fica a linha desta. Uma só: é ela, mesmo com outro nome.
    if [[ $(grep -cE '[0-9a-f]{64}' <<<"$lista") -gt 1 ]]; then lista=$(grep -F "$imagem" <<<"$lista" | grep -E '[0-9a-f]{64}'); fi
    grep -oE '[0-9a-f]{64,128}' <<<"$lista" | head -1 >"$base.soma"
    curl -fsSL --retry 3 -o "$base.parcial" "$pasta/$imagem"
    confere "$base" "$base.parcial" || { rm -f "$base.parcial"; echo "A soma da imagem não confere." >&2; exit 1; }
    mv "$base.parcial" "$base"
fi
if ((so_baixar)); then echo "$nome: imagem pronta"; exit 0; fi
confere "$base" "$base" || { echo "A imagem guardada está corrompida: apague $base" >&2; exit 1; }

# --------------------------------------------------------------- máquina
tmp=$(mktemp -d "$guardadas/vm-$nome.XXXXXX")
pid_vm=''
# shellcheck disable=SC2317  # chamada pelo trap
limpar() {
    local rc=$?
    trap - EXIT INT TERM
    [[ -z "$pid_vm" ]] || fechar_conexao
    if [[ -n "$pid_vm" ]]; then kill "$pid_vm" 2>/dev/null || true; wait "$pid_vm" 2>/dev/null || true; fi
    if [[ $rc -ne 0 && -f "$tmp/console" ]]; then cp "$tmp/console" "$guardadas/$nome-console.log"; fi
    rm -rf "$tmp"
    exit "$rc"
}
trap limpar EXIT
trap 'exit 130' INT TERM

ssh-keygen -q -t ed25519 -N '' -f "$tmp/chave"
mkdir "$tmp/semente"
printf 'instance-id: sht-%s\nlocal-hostname: sht-%s\n' "$nome" "$nome" >"$tmp/semente/meta-data"
cat >"$tmp/semente/user-data" <<FIM
#cloud-config
users:
  - name: teste
    shell: /bin/bash
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    lock_passwd: true
    ssh_authorized_keys: ["$(<"$tmp/chave.pub")"]
write_files:
  # Avisa no console que a máquina ligou. Depois mostra o estado dela, para o caso de o SSH se perder.
  - path: /etc/systemd/system/sht-diagnostico.service
    content: |
      [Unit]
      Description=Diagnóstico dos testes
      After=multi-user.target
      [Service]
      ExecStart=/bin/bash -c 'echo SHT-LIGADA >/dev/ttyS0; sleep 30; exec >/dev/ttyS0 2>&1; export PATH=\$PATH:/usr/sbin:/sbin; echo SHT-DIAGNOSTICO; systemctl --failed --no-pager --plain; systemctl is-active ufw firewalld sshd ssh nftables; ufw status verbose; ss -ltnp; ip -br address; ip route; iptables -S | grep -v ufw6 | head -90; journalctl -b --no-pager -o cat -u ufw -u sshd -u firewalld | tail -30; journalctl -k -b --no-pager -o cat | grep UFW | tail -5; echo SHT-FIM'
      [Install]
      WantedBy=multi-user.target
  - path: /etc/ssh/sshd_config.d/10-porta.conf
    content: "Port 2222\n"
  - path: /root/porta-ssh.cil
    content: "(portcon tcp 2222 (system_u object_r ssh_port_t ((s0) (s0))))\n"
runcmd:
  - "systemctl enable sht-diagnostico.service"
  - "if command -v semodule; then semodule -i /root/porta-ssh.cil; fi"
  - "systemctl restart ssh.service || systemctl restart sshd.service"
FIM
xorriso -as mkisofs -quiet -volid cidata -joliet -rock -o "$tmp/semente.iso" "$tmp/semente" 2>/dev/null

tamanho=$(qemu-img info --output=json "$base" | sed -nE 's/.*"virtual-size": ([0-9]+).*/\1/p' | sort -n | tail -1)
minimo=$((16 * 1024 ** 3))
qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$tmp/disco" "$((tamanho > minimo ? tamanho : minimo))"

truncate -s 64M "$tmp/pendrive"

for _ in {1..50}; do
    porta=$((RANDOM % 20000 + 20000))
    [[ -n "$(ss -Hltn "sport = :$porta")" ]] || break
done
qemu-system-x86_64 -name "sht-$nome" -machine q35,accel=kvm -cpu host -smp 2 -m 2560 \
    -display none -monitor none -serial "file:$tmp/console" \
    -drive "file=$tmp/disco,if=virtio,format=qcow2,cache=unsafe" \
    -drive "file=$tmp/semente.iso,if=virtio,format=raw,readonly=on" \
    -netdev "user,id=rede,hostfwd=tcp:127.0.0.1:$porta-:2222" -device virtio-net-pci,netdev=rede \
    -drive "file=$tmp/pendrive,if=none,id=pendrive,format=raw,cache=unsafe" -device qemu-xhci -device usb-storage,drive=pendrive,removable=on \
    -device virtio-rng-pci &
pid_vm=$!

opcoes_ssh=(-F /dev/null -i "$tmp/chave" -p "$porta" -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5
    -o ServerAliveInterval=15 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
    -o ControlMaster=auto -o "ControlPath=$tmp/conexao" -o ControlPersist=yes)
# shellcheck disable=SC2029  # os argumentos são expandidos aqui de propósito
na_vm() { ssh "${opcoes_ssh[@]}" teste@127.0.0.1 "$@"; }

# Uma conexão só para todos os comandos: o firewall bloqueia quem abre 6 em 30 segundos.
conexao_nova() { ssh -o ControlPath=none "${opcoes_ssh[@]}" teste@127.0.0.1 true; }
fechar_conexao() { ssh "${opcoes_ssh[@]}" -O exit teste@127.0.0.1 2>/dev/null || true; }

passo() { printf '\n== %ss: %s\n' "$SECONDS" "$*"; }
viva() { kill -0 "$pid_vm" 2>/dev/null || { echo "A máquina virtual desligou."; exit 1; }; }
# uso: esperar_ssh [pausa]
esperar_ssh() {
    local limite=$((SECONDS + 240))
    until na_vm true 2>/dev/null; do
        viva
        ((SECONDS < limite)) || { echo "O SSH não respondeu na porta 2222."; exit 1; }
        sleep "${1:-6}"
    done
}
vezes_ligada() { grep -ac SHT-LIGADA "$tmp/console" || true; }
# Espera pelo console, sem tentar o SSH: a rede do QEMU repete sozinha cada tentativa,
# e o limite do UFW só esquece quem passa 30 segundos sem tentar.
reiniciar() {
    local antes limite=$((SECONDS + 240)); antes=$(vezes_ligada)
    na_vm sudo systemctl reboot || true
    fechar_conexao
    until (($(vezes_ligada) > antes)); do
        viva
        ((SECONDS < limite)) || { echo "A máquina virtual não voltou a ligar."; exit 1; }
        sleep 1
    done
    esperar_ssh 40
}

quis() { [[ -z "${SHT_SO:-}" || ",$SHT_SO," == *",$1,"* ]]; }
certas=0; erradas=0
conferir() {
    local texto="$1"; shift
    if "$@" >"$tmp/saida" 2>&1; then
        echo "  ok      $texto"; certas=$((certas + 1))
    else
        echo "  ERRADO  $texto"; sed 's/^/          /' "$tmp/saida"; erradas=$((erradas + 1))
    fi
}
# uso: juntos TEXTO FUNÇÃO [TEXTO FUNÇÃO]...  Roda ao mesmo tempo o que não depende um do outro.
juntos() {
    local textos=() processos=() i
    while (($#)); do
        remoto "$2" >"$tmp/junto-${#textos[@]}" 2>&1 & processos+=($!)
        textos+=("$1"); shift 2
    done
    for i in "${!textos[@]}"; do
        conferir "${textos[i]}" _resultado "${processos[i]}" "$tmp/junto-$i"
    done
}
_resultado() { local rc=0; wait "$1" || rc=$?; cat "$2"; return "$rc"; }
# Cada função roda na máquina virtual, enviada por SSH.
remoto() { { declare -f "$1"; echo "$1"; } | na_vm bash -euo pipefail; }
# shellcheck disable=SC2317  # enviadas pela função remoto
{
v_firewall() {
    local regras; regras=$(sudo ufw status); echo "$regras"
    grep -x 'Status: active' <<<"$regras" && grep -E '^2222/tcp +LIMIT' <<<"$regras" && ! grep -E '^(22(/tcp)?|SSH) ' <<<"$regras"
}
v_boot() {
    systemctl is-active ufw.service fail2ban.service
    [[ "$(systemctl show secops-firewall --property=Result --value)" == success ]]
    sudo iptables -S INPUT | grep -x -- '-P INPUT DROP'; sudo ip6tables -S INPUT | grep -x -- '-P INPUT DROP'
    sudo ip6tables -S ufw6-user-input
}
v_fail2ban() { sudo fail2ban-client status sshd; }
v_kernel()   { [[ "$(sudo sysctl -n kernel.kptr_restrict)" == 2 ]]; }
v_dns()      { resolvectl status; resolvectl status | grep '9\.9\.9\.9' && getent ahosts kernel.org; }
}

# shellcheck source=testes/vm-verificar.sh
source testes/vm-verificar.sh

passo "ligando $nome"
esperar_ssh
na_vm 'cloud-init status --wait >/dev/null 2>&1 || true'
if [[ "$nome" == arch ]]; then
    passo "atualizando o Arch"
    na_vm sudo pacman -Syu --noconfirm >"$tmp/syu" 2>&1 || { tail -20 "$tmp/syu"; exit 1; }
    reiniciar
fi
# Metade das máquinas finge ter interface gráfica, para testar também os programas de janela.
case "$nome" in
    arch|fedora) na_vm 'sudo mkdir -p /usr/share/wayland-sessions && sudo touch /usr/share/wayland-sessions/teste.desktop' ;;
esac
lsm_antes=$(na_vm sudo cat /sys/kernel/security/lsm)

passo "simulação"
git ls-files --cached --others --exclude-standard -z | tar --null --files-from=- --create | na_vm 'mkdir -p toolkit && tar -x -C toolkit'
na_vm 'cd toolkit && ./install.sh --dry-run' >"$tmp/simulacao" 2>&1 || { cat "$tmp/simulacao"; exit 1; }

passo "instalação"
rc=0; na_vm "cd toolkit && ./install.sh --yes${SHT_SO:+ --so $SHT_SO}" 2>&1 | tee "$guardadas/$nome-instalacao.log" || rc=$?
[[ $rc -eq 0 ]] || { echo "$nome: a instalação saiu com código $rc"; [[ -n "${SHT_MANTER:-}" ]] || exit 1; }

passo "verificações"
conferir "nova conexão SSH na porta 2222" conexao_nova
conferir "firewall ligado, só com a porta do SSH" remoto v_firewall
conferir "fail2ban vigiando o SSH" remoto v_fail2ban
if quis kernel; then conferir "ajustes do kernel" remoto v_kernel; fi
if quis dns; then conferir "DNS do Quad9 em uso" remoto v_dns; fi
if [[ -z "${SHT_SO:-}" ]]; then
    conferir "instalar de novo não muda nada" remoto v_reinstalar
    case "$nome" in fedora) conferir "Brave com a política do Bitwarden" remoto v_brave ;; esac
    conferir "a tela do secops abre" remoto v_painel
    conferir "o fail2ban bloqueia de verdade, em IPv4 e IPv6" remoto v_banir
    conferir "abrir, bloquear e regra padrão; SSH pede confirmação" remoto v_admin
    passo "antivírus e verificações agendadas"
    juntos "vírus em Downloads é isolado, avisado e restaurado" v_antivirus "horários e verificações do sistema" v_scans
    passo "VPN, portas e pendrive"
    conferir "VPN liga, leva IPv4, IPv6 e DNS, e desliga" remoto v_vpn
    conferir "cortar o servidor da VPN" remoto v_vpn_corta
    juntos "queda da VPN avisa e a internet volta" v_vpn_caiu "porta nova avisa uma vez só" v_portas
    juntos "OpenVPN liga, e a queda avisa e solta a internet" v_openvpn "vírus no pendrive avisa e não move" v_pendrive
fi

passo "reiniciando"
reiniciar
v_depois() { conexao_nova && remoto v_firewall && remoto v_boot && { ! quis dns || remoto v_dns; }; }
conferir "SSH, firewall e DNS depois de reiniciar" v_depois
lsm_depois=$(na_vm sudo cat /sys/kernel/security/lsm)
case "$nome" in
    arch)            conferir "AppArmor ligado no boot ($lsm_depois)" grep -w apparmor <<<"$lsm_depois" ;;
    fedora|opensuse) conferir "proteção do sistema como antes ($lsm_depois)" test "$lsm_antes" == "$lsm_depois" ;;
esac

passo "desfazendo como o README ensina"
# Extrai os comandos do próprio README, para os dois não divergirem.
comandos() { awk -v t="$1" 'index($0, "**" t) == 1 { achou = 1 } achou && /^```$/ { exit } dentro { print } achou && /^```bash$/ { dentro = 1 }' README.md; }
desfazer() { { echo 'set -e'; comandos "$1"; } | na_vm bash; }
[[ -n "$(comandos Firewall)" ]] || { echo "Não achei os comandos no README."; exit 1; }
conferir "desfazer: firewall" desfazer "Firewall"
case "$nome" in fedora|opensuse) if na_vm 'systemctl cat firewalld' &>/dev/null; then na_vm sudo firewall-offline-cmd --add-port=2222/tcp; conferir "desfazer: firewalld de volta" desfazer "Fedora e openSUSE"; fi ;; esac
conferir "desfazer: fail2ban" desfazer "fail2ban"
if quis kernel; then conferir "desfazer: kernel" desfazer "Kernel"; fi
if quis dns; then conferir "desfazer: DNS" desfazer "DNS"; fi
if [[ -z "${SHT_SO:-}" ]]; then
    conferir "desfazer: painel e VPN" desfazer "Painel"
    conferir "não sobrou nada do painel" remoto v_sem_painel
    conferir "desfazer: navegadores" desfazer "Navegadores"
    conferir "desfazer: sandbox" desfazer "Atalhos"
fi
if [[ "$nome" == arch ]]; then
    na_vm "sudo sed -i 's/ *lsm=landlock,lockdown,yama,integrity,apparmor,bpf//' /etc/default/grub"
    conferir "desfazer: AppArmor no boot" desfazer "AppArmor"
fi
na_vm sudo git -C /etc diff --stat sht-estado-inicial || true
reiniciar
# shellcheck disable=SC2317  # enviada pela função remoto
v_desfeito() {
    ! sudo ufw status | grep 'Status: active' || return 1
    ! resolvectl status | grep '9\.9\.9\.9' || return 1
    getent ahosts kernel.org
}
conferir "desfeito: SSH responde, UFW desligado, DNS de antes" remoto v_desfeito
conferir "desfeito: boot como antes" test "$lsm_antes" == "$(na_vm sudo cat /sys/kernel/security/lsm)"

if [[ -n "${SHT_MANTER:-}" ]]; then
    echo "Para entrar: ssh ${opcoes_ssh[*]} teste@127.0.0.1"
    wait "$pid_vm"
fi
passo "fim"
if ((erradas)); then echo "$nome: $erradas verificações erradas"; exit 1; fi
echo "$nome: $certas verificações ok"
