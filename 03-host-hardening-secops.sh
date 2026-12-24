#!/usr/bin/env bash
# ==============================================================================
# 03-host-hardening-secops.sh — Hardening, controle de acesso e monitoramento
# Alvo: workstation openSUSE Tumbleweed (Leap/Slowroll com ressalvas de nomes
# de pacote) rodando Wayland.
#
# USO:
#   chmod +x 03-host-hardening-secops.sh
#   sudo ./03-host-hardening-secops.sh
#   (se rodar como root direto, informe o usuário: SECOPS_USER=fulano ./script)
#
# ESTRUTURA:
#   BLOCO ROOT    -> funções root_*  : pacotes, serviços, /etc, units, plugin zypp
#   BLOCO USUÁRIO -> funções user_*  : aliases, environment.d, gsettings
#                    (executadas como $TARGET_USER via runuser, nunca como root,
#                    para não escrever em $HOME seguindo symlinks do usuário)
#
# IDEMPOTÊNCIA: arquivos só são regravados se o conteúdo mudou (write_file),
# pacotes só são instalados se ausentes, regras UFW duplicadas são ignoradas,
# blocos em rc files usam marcadores.
#
# DIFERENÇAS DO openSUSE QUE ESTE SCRIPT TRATA:
#   • firewalld é o padrão -> desativado/mascarado para o UFW assumir
#   • serviços: freshclam/clamd (não clamav-freshclam), cron/cronie detectados
#   • OpenVPN: template openvpn@<nome>.service lê /etc/openvpn/<nome>.conf
#     (não existe openvpn-client@.service como no Arch)
#   • Sem hooks do pacman: usa plugin de commit do zypp (etckeeper/rkhunter)
#   • Bootloader: GRUB2 (grub2-mkconfig) ou systemd-boot (sdbootutil)
#   • SELinux é suportado nativamente: se estiver ativo, o script NÃO o troca
#     por AppArmor (ver root_mac)
#
# LOG: /var/log/secops/hardening-<timestamp>.log (permissão 600)
# ==============================================================================

set -euo pipefail

# ==============================================================================
# CONFIGURAÇÃO
# ==============================================================================

readonly LSM_LIST="landlock,lockdown,yama,integrity,apparmor,bpf"
readonly LOG_DIR="/var/log/secops"
readonly STATE_DIR="/var/lib/secops"
readonly TIMESTAMP="$(date '+%Y-%m-%d_%H-%M-%S')"
readonly LOG_FILE="${LOG_DIR}/hardening-${TIMESTAMP}.log"
readonly MONITOR_PY="/usr/local/lib/secops/secops-monitor.py"
readonly OVPN_DIR="/etc/openvpn"
readonly VPN_UNIT_NAME="br-auto"

# Itens "a|b|c" = nomes alternativos (usa o primeiro que existir no repositório)
readonly PACOTES_OBRIGATORIOS=(
    "ufw"
    "clamav"
    "openvpn"
    "fail2ban"
    "firejail"
    "etckeeper"
    "git-core|git"
    "python313"
    "libnotify-tools"
    "curl"
    "iputils"
    "iproute2"
    "xdg-desktop-portal"
)
# Opcionais: se faltar, só avisa e a etapa dependente é pulada/degradada
readonly PACOTES_OPCIONAIS=(
    "rkhunter"
    "NetworkManager-openvpn"
    "etckeeper-zypp-plugin"
    "systemd-resolved|systemd-network"
    "python3-systemd|python313-systemd|python312-systemd|python311-systemd"
)

# Apps abertos SEMPRE sob Firejail (equivale a um "firecfg" seletivo). Ferramentas
# administrativas ficam de fora de propósito. Só vira symlink se o binário existir.
readonly FIREJAIL_APPS=(firefox chromium vlc mpv evince zathura
                        transmission-gtk transmission-qt libreoffice)

TARGET_USER=""; TARGET_UID=""; TARGET_HOME=""
FILE_CHANGED=0
FRESH_SVC="freshclam"

# ==============================================================================
# HELPERS DE OUTPUT / LOG
# ==============================================================================

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
BLUE='\033[0;34m'; CYAN='\033[0;36m'; NC='\033[0m'

_ts()    { date '+%Y-%m-%d %H:%M:%S'; }
log()    { echo -e "${GREEN}[$(_ts)] [INFO]${NC}   $1"; }
warn()   { echo -e "${YELLOW}[$(_ts)] [AVISO]${NC}  $1"; }
erro()   { echo -e "${RED}[$(_ts)] [ERRO]${NC}   $1"; exit 1; }
titulo() { echo -e "\n${BLUE}[$(_ts)] ========== $1 ==========${NC}"; }
passo()  { echo -e "${CYAN}[$(_ts)] [PASSO]${NC}  $1"; }

iniciar_log() {
    install -d -m 700 "$LOG_DIR"
    install -m 600 /dev/null "$LOG_FILE"
    # Terminal com cores; arquivo de log sem sequências ANSI
    exec > >(tee >(sed 's/\x1b\[[0-9;]*m//g' >> "$LOG_FILE")) 2>&1
}

# ==============================================================================
# HELPERS GERAIS
# ==============================================================================

# Grava stdin em DEST somente se o conteúdo mudou. Define FILE_CHANGED=0/1.
# uso: write_file DEST [MODO=0644] [DONO:GRUPO=root:root] <<'EOF' ... EOF
write_file() {
    local dest="$1" mode="${2:-0644}" owner="${3:-root:root}" tmp
    tmp="$(mktemp)"
    cat > "$tmp"
    install -d -m 755 "$(dirname "$dest")"
    if [[ -f "$dest" ]] && cmp -s "$tmp" "$dest"; then
        FILE_CHANGED=0
    else
        install -m "$mode" -o "${owner%%:*}" -g "${owner##*:}" "$tmp" "$dest"
        FILE_CHANGED=1
    fi
    rm -f "$tmp"
    chmod "$mode" "$dest"
    chown "$owner" "$dest"
}

unit_exists() { systemctl list-unit-files "$1" --no-legend 2>/dev/null | grep -q "^$1"; }

# Devolve o nome do primeiro serviço systemd existente entre os candidatos
detectar_servico() {
    local cand
    for cand in "$@"; do
        if unit_exists "${cand}.service"; then echo "$cand"; return 0; fi
    done
    return 1
}

selinux_ativo() {
    { [[ -r /sys/kernel/security/lsm ]] && grep -qw selinux /sys/kernel/security/lsm; } \
        || { [[ -r /etc/selinux/config ]] && grep -qE '^SELINUX=(enforcing|permissive)' /etc/selinux/config; }
}

# --- zypper (não interativo; em conflito responde "não" e falha) --------------
zypper_install()  { zypper --non-interactive install --auto-agree-with-licenses "$@"; }
pkg_disponivel()  { zypper --non-interactive --quiet info "$1" &>/dev/null; }

# Instala o primeiro candidato disponível de "a|b|c" (pula se já instalado).
# Retorno: 0 = ok | 1 = falhou | 2 = nenhum candidato existe
zypper_install_alt() {
    local spec="$1" cand escolhido=""
    local -a candidatos
    IFS='|' read -ra candidatos <<< "$spec"
    for cand in "${candidatos[@]}"; do
        if rpm -q "$cand" &>/dev/null; then log "  ✔ ${cand} (já instalado)"; return 0; fi
    done
    for cand in "${candidatos[@]}"; do
        if pkg_disponivel "$cand"; then escolhido="$cand"; break; fi
    done
    [[ -z "$escolhido" ]] && return 2
    if zypper_install "$escolhido"; then log "  ✔ ${escolhido}"; return 0; fi
    warn "  ✘ Falha ao instalar ${escolhido}."
    return 1
}

# Executa comando como o usuário alvo
as_user() { runuser -u "$TARGET_USER" -- "$@"; }

# Idem, mas com o barramento D-Bus da sessão gráfica (gsettings, notify-send...)
as_user_session() {
    runuser -u "$TARGET_USER" -- env \
        XDG_RUNTIME_DIR="/run/user/${TARGET_UID}" \
        DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/${TARGET_UID}/bus" "$@"
}

# Anexa um bloco delimitado por marcadores a um arquivo do usuário (idempotente)
user_ensure_block() {
    local file="$1" marker="$2" content="$3"
    as_user touch "$file"
    if as_user grep -qF "# >>> ${marker} >>>" "$file"; then
        log "  bloco '${marker}' já presente em ${file}"
        return 0
    fi
    printf '\n# >>> %s >>>\n%s\n# <<< %s <<<\n' "$marker" "$content" "$marker" \
        | as_user tee -a "$file" >/dev/null
    log "  bloco '${marker}' adicionado em ${file}"
}

# ==============================================================================
# PRÉ-REQUISITOS
# ==============================================================================

detectar_sistema() {
    titulo "Detectando sistema"
    [[ -f /etc/os-release ]] || erro "/etc/os-release não encontrado."
    # shellcheck source=/dev/null
    . /etc/os-release
    if [[ "${ID:-}" != opensuse* && "${ID_LIKE:-}" != *suse* ]]; then
        erro "Distribuição não suportada: ${PRETTY_NAME:-?} (este script é só para openSUSE)."
    fi
    command -v zypper &>/dev/null || erro "zypper não encontrado."
    log "Sistema: ${PRETTY_NAME:-${ID}}"
    [[ "${ID:-}" == "opensuse-tumbleweed" ]] \
        || warn "Pensado para Tumbleweed; em Leap/Slowroll alguns pacotes podem ter outro nome."
    # MicroOS/Aeon/Kalpa montam /usr somente leitura
    if findmnt -no OPTIONS /usr 2>/dev/null | tr ',' '\n' | grep -qx ro; then
        erro "Sistema transacional (MicroOS/Aeon/Kalpa) detectado: este script não é compatível."
    fi
}

resolver_usuario_alvo() {
    TARGET_USER="${SECOPS_USER:-${SUDO_USER:-}}"
    if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" ]]; then
        TARGET_USER="$(logname 2>/dev/null || true)"
    fi
    if [[ -z "$TARGET_USER" || "$TARGET_USER" == "root" ]] || ! id "$TARGET_USER" &>/dev/null; then
        erro "Usuário alvo não identificado. Use sudo a partir da conta do usuário ou SECOPS_USER=nome."
    fi
    TARGET_UID="$(id -u "$TARGET_USER")"
    TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
    [[ -d "$TARGET_HOME" ]] || erro "HOME de ${TARGET_USER} não encontrado."
    log "Usuário alvo: ${TARGET_USER} (uid ${TARGET_UID}, home ${TARGET_HOME})"
}

# ==============================================================================
#                              BLOCO ROOT
# ==============================================================================

root_instalar_pacotes() {
    titulo "[ROOT] Instalando pacotes (zypper)"
    passo "Atualizando metadados dos repositórios..."
    zypper --non-interactive refresh || warn "Falha ao atualizar metadados. Prosseguindo com o cache."
    warn "Tumbleweed deve ser atualizado em bloco (zypper dup). Se não fez isso hoje,"
    warn "considere cancelar, rodar 'sudo zypper dup', reiniciar e executar de novo."

    local spec rc
    passo "Pacotes obrigatórios..."
    for spec in "${PACOTES_OBRIGATORIOS[@]}"; do
        rc=0; zypper_install_alt "$spec" || rc=$?
        [[ "$rc" -eq 2 ]] && erro "Pacote obrigatório não encontrado nos repositórios: ${spec}"
        [[ "$rc" -ne 0 ]] && erro "Falha ao instalar pacote obrigatório: ${spec}"
    done

    # Daemon de cron: o openSUSE traz 'cron' por padrão; 'cronie' conflita com ele.
    if rpm -q cron &>/dev/null || rpm -q cronie &>/dev/null; then
        log "  ✔ daemon de cron já instalado"
    else
        rc=0; zypper_install_alt "cronie|cron" || rc=$?
        [[ "$rc" -ne 0 ]] && erro "Não foi possível instalar um daemon de cron."
    fi

    passo "Pacotes opcionais..."
    for spec in "${PACOTES_OPCIONAIS[@]}"; do
        rc=0; zypper_install_alt "$spec" || rc=$?
        [[ "$rc" -eq 2 ]] && warn "  '${spec}' não está nos repositórios — etapa dependente será pulada/degradada."
    done
    log "Instalação de pacotes concluída."
}

# ------------------------------------------------------------------------------
# 1. Firewall (ufw)
# ------------------------------------------------------------------------------
root_firewall() {
    titulo "[ROOT] UFW — firewall"

    # Dois gerenciadores de firewall brigam entre si: desativa os concorrentes.
    # Para reverter: systemctl unmask firewalld && systemctl enable --now firewalld
    local svc
    for svc in firewalld nftables; do
        if unit_exists "${svc}.service" && { systemctl is-enabled "$svc" &>/dev/null || systemctl is-active "$svc" &>/dev/null; }; then
            warn "${svc} ativo/habilitado: desativando para o UFW assumir."
            systemctl disable --now "$svc" || true
        fi
    done
    unit_exists firewalld.service && systemctl mask firewalld

    ufw default deny incoming
    ufw default allow outgoing
    ufw default deny routed
    ufw logging low

    # SSH só se o servidor existir/estiver ativo; 'limit' = rate-limit anti força bruta
    if systemctl is-active sshd &>/dev/null || systemctl is-enabled sshd &>/dev/null; then
        ufw limit ssh comment 'SSH (rate-limited)'
        warn "sshd ativo: regra SSH (limit) criada."
    else
        log "sshd inativo: nenhuma porta de entrada liberada."
    fi

    # libvirt: virbr0 precisa de DHCP/DNS dos guests para o host e de forward dos
    # guests para fora (o retorno é ESTABLISHED, já aceito). Regras presas à
    # interface: nada é aberto para a rede externa.
    if rpm -q libvirt-daemon &>/dev/null || ip link show virbr0 &>/dev/null; then
        passo "libvirt/virbr0 detectado — liberando só DHCP/DNS na interface virtual"
        ufw allow in on virbr0 to any port 67 proto udp comment 'libvirt DHCP'
        ufw allow in on virbr0 to any port 53 proto udp comment 'libvirt DNS'
        ufw allow in on virbr0 to any port 53 proto tcp comment 'libvirt DNS'
        ufw route allow in on virbr0 comment 'libvirt guests -> fora'
    else
        log "virbr0/libvirt ausente: nenhuma regra de interface virtual."
    fi

    systemctl enable --now ufw
    ufw --force enable
    ufw status verbose
    if command -v docker &>/dev/null; then
        warn "Docker: portas publicadas (-p) passam POR FORA do UFW. Publique em 127.0.0.1."
    fi
}

# ------------------------------------------------------------------------------
# Plugin de commit do zypp (equivalente aos hooks do pacman)
# O zypp executa plugins de /usr/lib/zypp/plugins/commit/ antes/depois de cada
# transação. Este plugin cobre o que o pacote etckeeper-zypp-plugin não cobre
# (e a baseline do rkhunter). Protocolo: frames terminados em NUL; responde ACK.
# ------------------------------------------------------------------------------
root_zypp_hooks() {
    titulo "[ROOT] Plugin zypp — etckeeper e rkhunter em cada transação"
    write_file /usr/lib/zypp/plugins/commit/secops-hooks 0755 <<'PYEOF'
#!/usr/bin/python3
"""Plugin de commit do zypp (secops): commits do etckeeper e baseline do rkhunter."""
import glob
import os
import subprocess
import sys

OWN = "secops-hooks"


def etckeeper_plugin_nativo():
    return any(OWN not in p for p in glob.glob("/usr/lib/zypp/plugins/commit/*etckeeper*"))


def run(cmd):
    if os.path.exists(cmd[0]):
        # stdout/stderr descartados: stdout é o canal do protocolo com o zypp
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)


def frame():
    buf = bytearray()
    while True:
        c = sys.stdin.buffer.read(1)
        if not c:
            return None
        if c == b"\0":
            return buf.decode("utf-8", "replace")
        buf += c


def main():
    while True:
        fr = frame()
        if fr is None:
            return
        cmd = fr.split("\n", 1)[0].strip()
        if cmd == "COMMITBEGIN" and not etckeeper_plugin_nativo():
            run(["/usr/bin/etckeeper", "pre-install"])
        elif cmd == "COMMITEND":
            if not etckeeper_plugin_nativo():
                run(["/usr/bin/etckeeper", "post-install"])
            run(["/usr/bin/rkhunter", "--propupd", "--nolog", "--quiet"])
        sys.stdout.buffer.write(b"ACK\n\n\0")
        sys.stdout.buffer.flush()
        if cmd == "_DISCONNECT":
            return


if __name__ == "__main__":
    main()
PYEOF
    log "Plugin zypp instalado (rkhunter --propupd após cada transação: o gerenciador de pacotes vira a fronteira de confiança)."
}

# ------------------------------------------------------------------------------
# 1. Integridade: etckeeper
# ------------------------------------------------------------------------------
root_etckeeper() {
    titulo "[ROOT] etckeeper — versionamento de /etc"
    local conf=/etc/etckeeper/etckeeper.conf
    if [[ -f "$conf" ]]; then
        sed -i -E 's/^#[[:space:]]*VCS="git"/VCS="git"/; s/^VCS="(hg|bzr|darcs)"/#VCS="\1"/' "$conf"
        sed -i -E 's/^#?HIGHLEVEL_PACKAGE_MANAGER=.*/HIGHLEVEL_PACKAGE_MANAGER=zypper/; s/^#?LOWLEVEL_PACKAGE_MANAGER=.*/LOWLEVEL_PACKAGE_MANAGER=rpm/' "$conf"
    fi

    if [[ ! -d /etc/.git ]]; then
        passo "Inicializando repositório em /etc..."
        etckeeper init
        git -C /etc config user.name  "etckeeper"
        git -C /etc config user.email "etckeeper@$(hostname)"
        etckeeper commit "Baseline inicial (secops hardening)" || true
    else
        log "/etc já versionado."
    fi
    # /etc contém segredos (shadow, chaves, perfis VPN): nunca publique este repo.
    chmod 700 /etc/.git
    warn "O histórico de /etc contém segredos. NÃO configure remote público."

    # Timer periódico (commit de mudanças feitas fora do zypper)
    if unit_exists etckeeper.timer; then
        systemctl enable --now etckeeper.timer
        log "etckeeper.timer (do pacote) habilitado."
    else
        write_file /etc/systemd/system/secops-etckeeper.service <<'EOF'
[Unit]
Description=etckeeper: commit automático de /etc

[Service]
Type=oneshot
ExecStart=/usr/bin/etckeeper commit "Commit automático (timer)"
SuccessExitStatus=0 1
EOF
        write_file /etc/systemd/system/secops-etckeeper.timer <<'EOF'
[Unit]
Description=etckeeper: commit diário de /etc

[Timer]
OnCalendar=daily
Persistent=true
RandomizedDelaySec=30min

[Install]
WantedBy=timers.target
EOF
        systemctl daemon-reload
        systemctl enable --now secops-etckeeper.timer
        log "secops-etckeeper.timer habilitado."
    fi
}

# ------------------------------------------------------------------------------
# 1. Integridade: rkhunter (opcional no openSUSE)
# ------------------------------------------------------------------------------
root_rkhunter() {
    titulo "[ROOT] rkhunter — baseline e verificações"
    if ! command -v rkhunter &>/dev/null; then
        warn "rkhunter não está nos repositórios configurados. Pulando (veja o repositório security: do OBS, por sua conta e risco)."
        return 0
    fi

    write_file /etc/rkhunter.conf.local <<'EOF'
# Gerado por 03-host-hardening-secops.sh (não é sobrescrito por updates do pacote)
# Valida arquivos pelo rpm: reduz falsos positivos após atualizações
PKGMGR=RPM
UPDATE_MIRRORS=1
MIRRORS_MODE=0
WEB_CMD=/usr/bin/curl
ALLOW_SSH_ROOT_USER=no
# Artefatos legítimos do etckeeper/git em /etc
ALLOWHIDDENDIR=/etc/.git
ALLOWHIDDENDIR=/etc/.etckeeper
ALLOWHIDDENFILE=/etc/.gitignore
ALLOWHIDDENFILE=/etc/.etckeeper
# grep >= 3.8 instala egrep/fgrep como scripts shell
SCRIPTWHITELIST=/usr/bin/egrep
SCRIPTWHITELIST=/usr/bin/fgrep
EOF

    passo "Atualizando assinaturas..."
    rkhunter --update --nocolors || warn "rkhunter --update retornou aviso (códigos 1/2 = sem novidades/mirror indisponível)."

    if [[ ! -s /var/lib/rkhunter/db/rkhunter.dat ]]; then
        passo "Gerando baseline inicial (--propupd)..."
        rkhunter --propupd --nocolors
    else
        log "Baseline já existe (/var/lib/rkhunter/db/rkhunter.dat)."
    fi

    # Wrapper: roda update + check e emite ALERT no journal (o monitor notifica)
    write_file /usr/local/sbin/secops-rkhunter-run 0750 <<'EOF'
#!/usr/bin/env bash
set -uo pipefail
/usr/bin/rkhunter --update --nocolors --quiet || true
out="$(/usr/bin/rkhunter --check --skip-keypress --report-warnings-only --nocolors 2>&1)"
rc=$?
if [[ -n "$out" || $rc -ne 0 ]]; then
    logger -t secops-audit -p auth.warning "ALERT: rkhunter reportou avisos (veja o LOGFILE do rkhunter)"
    printf '%s\n' "$out" | logger -t secops-rkhunter -p auth.notice
fi
exit 0
EOF

    write_file /etc/systemd/system/secops-rkhunter.service <<'EOF'
[Unit]
Description=Verificação periódica de rootkits (rkhunter)
After=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/secops-rkhunter-run
Nice=19
IOSchedulingClass=idle
EOF
    write_file /etc/systemd/system/secops-rkhunter.timer <<'EOF'
[Unit]
Description=rkhunter semanal

[Timer]
OnCalendar=weekly
Persistent=true
RandomizedDelaySec=1h

[Install]
WantedBy=timers.target
EOF
    systemctl daemon-reload
    systemctl enable --now secops-rkhunter.timer
    log "secops-rkhunter.timer habilitado (semanal, Persistent=true)."
}

# ------------------------------------------------------------------------------
# 2. Antimalware: ClamAV (parte root)
# No openSUSE os serviços são freshclam.service / clamd.service (detecção dinâmica).
# ------------------------------------------------------------------------------
root_clamav() {
    titulo "[ROOT] ClamAV — atualização contínua de assinaturas"
    local conf
    for conf in /etc/clamd.conf /etc/freshclam.conf /etc/clamav/clamd.conf /etc/clamav/freshclam.conf; do
        if [[ -f "$conf" ]] && grep -q '^Example' "$conf"; then
            sed -i 's/^Example/#Example/' "$conf"
            log "Linha 'Example' comentada em ${conf}"
        fi
    done

    local svc=""
    svc=$(detectar_servico clamav-freshclam freshclam) || true
    if [[ -z "$svc" ]]; then
        warn "Serviço do freshclam não encontrado — atualização automática desativada."
        warn "Verifique com: systemctl list-unit-files | grep -i fresh"
        return 0
    fi
    FRESH_SVC="$svc"

    if ! compgen -G "/var/lib/clamav/*.c[lv]d" >/dev/null; then
        passo "Primeira carga da base de assinaturas (freshclam)..."
        systemctl stop "$svc" 2>/dev/null || true
        freshclam || warn "freshclam falhou (rede/mirror/config). O serviço tentará de novo."
    fi
    systemctl enable --now "${svc}.service"
    log "${svc}.service ativo."
    log "clamd (daemon) não é habilitado: consome RAM; as varreduras usam clamscan sob demanda."
}

# ------------------------------------------------------------------------------
# 2. Sandboxing: Firejail (parte root)
# ------------------------------------------------------------------------------
root_firejail() {
    titulo "[ROOT] Firejail — sandbox compatível com Wayland"

    # Binário setuid: restringe quem pode usá-lo ao usuário alvo.
    write_file /etc/firejail/firejail.users 0644 <<EOF
${TARGET_USER}
EOF

    # Perfil para código NÃO confiável. 'x11 none' remove o socket X11 (sem
    # fallback inseguro para XWayland); o socket Wayland em $XDG_RUNTIME_DIR
    # permanece acessível, pois não é bloqueado por estes includes.
    write_file /etc/firejail/secops-untrusted.profile <<'EOF'
# Perfil Firejail para binários/programas não confiáveis (secops)
include disable-common.inc
include disable-devel.inc
include disable-programs.inc
include disable-xdg.inc

caps.drop all
ipc-namespace
machine-id
nodvd
nogroups
nonewprivs
noroot
notv
nou2f
novideo
protocol unix,inet,inet6
seccomp
shell none
disable-mnt
private-tmp
private-dev
dbus-user none
dbus-system none
x11 none
EOF

    # Wrapper: sandbox-run [--net | --net-iface IFACE] <programa> [args...]
    write_file /usr/local/bin/sandbox-run 0755 <<'EOF'
#!/usr/bin/env bash
# sandbox-run — executa um programa não confiável em Firejail restrito.
#   • sem rede por padrão (--net=none); --net libera a rede do host;
#     --net-iface IFACE usa netns + netfilter do Firejail sobre essa interface
#   • HOME vazio (--private) ou só o próprio binário (se estiver no HOME)
#   • exige sessão Wayland e força toolkits em Wayland: sem fallback para X11
set -euo pipefail

net_mode=none; iface=""
usage() { echo "uso: sandbox-run [--net | --net-iface IFACE] <programa> [args...]"; exit "${1:-2}"; }
while [[ $# -gt 0 ]]; do
    case "$1" in
        --net)       net_mode=host; shift ;;
        --net-iface) net_mode=iface; iface="${2:-}"; [[ -n "$iface" ]] || usage; shift 2 ;;
        -h|--help)   usage 0 ;;
        --)          shift; break ;;
        -*)          echo "opção desconhecida: $1" >&2; usage ;;
        *)           break ;;
    esac
done
[[ $# -ge 1 ]] || usage

: "${XDG_RUNTIME_DIR:=/run/user/$(id -u)}"
[[ -n "${WAYLAND_DISPLAY:-}" ]] || { echo "Sem WAYLAND_DISPLAY: recusando (sem fallback X11)." >&2; exit 1; }
sock="$WAYLAND_DISPLAY"; [[ "$sock" == /* ]] || sock="${XDG_RUNTIME_DIR}/${sock}"
[[ -S "$sock" ]] || { echo "Socket Wayland não encontrado: $sock" >&2; exit 1; }

opts=(--quiet --profile=/etc/firejail/secops-untrusted.profile
      --env=GDK_BACKEND=wayland --env=QT_QPA_PLATFORM=wayland
      --env=SDL_VIDEODRIVER=wayland --env=MOZ_ENABLE_WAYLAND=1
      --env=ELECTRON_OZONE_PLATFORM_HINT=wayland --env=DISPLAY=)
case "$net_mode" in
    none)  opts+=(--net=none) ;;
    iface) opts+=(--net="$iface" --netfilter) ;;
    host)  : ;;
esac

target="$(command -v -- "$1" || true)"
[[ -n "$target" ]] || { echo "programa não encontrado: $1" >&2; exit 127; }
target="$(readlink -f -- "$target")"
shift
if [[ "$target" == "$HOME"/* ]]; then
    # Home contém só o binário (somente leitura): whitelist já cria um HOME tmpfs.
    opts+=(--whitelist="$target" --read-only="$target")
else
    opts+=(--private)
fi
exec firejail "${opts[@]}" -- "$target" "$@"
EOF

    # Symlinks seletivos (equivalente ao firecfg, só para os apps da lista).
    passo "Integrando apps selecionados (symlinks em /usr/local/bin)..."
    local app
    for app in "${FIREJAIL_APPS[@]}"; do
        [[ -x "/usr/bin/${app}" ]] || continue
        if [[ -e "/usr/local/bin/${app}" && ! -L "/usr/local/bin/${app}" ]]; then
            warn "  /usr/local/bin/${app} existe e não é symlink — mantido."
            continue
        fi
        ln -sfn /usr/bin/firejail "/usr/local/bin/${app}"
        log "  ${app} -> firejail"
    done
    warn "Não use 'sudo firecfg' sem argumentos: ele sandboxa tudo e quebra ferramentas administrativas."
}

# ------------------------------------------------------------------------------
# 3. VPN com seleção por latência
# ------------------------------------------------------------------------------
root_vpn() {
    titulo "[ROOT] OpenVPN — seleção por latência (Brasil) + proteção de DNS"

    # systemd-resolved é a base da proteção contra DNS leak
    if unit_exists systemd-resolved.service; then
        systemctl enable --now systemd-resolved
        # O netconfig (padrão do openSUSE) reescreve /etc/resolv.conf: desliga a política
        if [[ -f /etc/sysconfig/network/config ]] && grep -qE '^NETCONFIG_DNS_POLICY="[^"]+"' /etc/sysconfig/network/config; then
            cp -a /etc/sysconfig/network/config /etc/sysconfig/network/config.secops.bak
            sed -i -E 's/^NETCONFIG_DNS_POLICY=.*/NETCONFIG_DNS_POLICY=""/' /etc/sysconfig/network/config
            log "NETCONFIG_DNS_POLICY desativado (backup .secops.bak) para o resolved controlar o DNS."
        fi
        if [[ "$(readlink -f /etc/resolv.conf)" != "/run/systemd/resolve/stub-resolv.conf" ]]; then
            warn "Apontando /etc/resolv.conf para o stub do systemd-resolved (backup em .secops.bak)."
            [[ -e /etc/resolv.conf && ! -L /etc/resolv.conf ]] && cp -a /etc/resolv.conf /etc/resolv.conf.secops.bak
            ln -sf /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
        fi
        if systemctl is-active NetworkManager &>/dev/null; then
            write_file /etc/NetworkManager/conf.d/20-secops-dns.conf <<'EOF'
[main]
dns=systemd-resolved
EOF
            [[ "$FILE_CHANGED" -eq 1 ]] && warn "NetworkManager reconfigurado; aplica no próximo restart/boot do serviço."
        fi
    else
        warn "systemd-resolved indisponível: a proteção contra DNS leak NÃO funcionará"
        warn "(o hook de DNS aborta a conexão, em vez de vazar). Instale o pacote do resolved."
    fi

    install -d -m 700 "${OVPN_DIR}/client" "${OVPN_DIR}/client/scripts" \
                      "${OVPN_DIR}/client/profiles" "${OVPN_DIR}/client/profiles/br"
    install -d -m 755 /etc/secops

    # No openSUSE o template é openvpn@.service (lê /etc/openvpn/<nome>.conf).
    # Templates não se "habilitam" sem instância; o seletor habilita
    # openvpn@br-auto com --persist.
    unit_exists 'openvpn@.service' || erro "openvpn@.service ausente (pacote openvpn)."
    log "Template openvpn@.service disponível (instância: openvpn@${VPN_UNIT_NAME})."

    # Hook up/down: aplica DNS do túnel no systemd-resolved (rota ~. = todo DNS pelo túnel)
    write_file "${OVPN_DIR}/client/scripts/secops-dns-updown.sh" 0750 <<'EOF'
#!/usr/bin/env bash
# Chamado pelo OpenVPN (up / down). Variáveis: $dev, $script_type, foreign_option_N.
# Fail-closed: sem DNS do túnel, aborta a conexão em vez de vazar DNS.
set -euo pipefail
[[ -r /etc/secops/vpn-dns.conf ]] && . /etc/secops/vpn-dns.conf   # opcional: VPN_DNS="a b"

block_v6() {   # sem IPv6 no túnel: bloqueia rotas v6 para evitar vazamento
    ip -6 route replace unreachable ::/1      2>/dev/null || true
    ip -6 route replace unreachable 8000::/1  2>/dev/null || true
}
unblock_v6() {
    ip -6 route del unreachable ::/1      2>/dev/null || true
    ip -6 route del unreachable 8000::/1  2>/dev/null || true
}

case "${script_type:-}" in
    up)
        servers="${VPN_DNS:-}"
        if [[ -z "$servers" ]]; then
            for opt in $(compgen -A variable | grep '^foreign_option_' || true); do
                v="${!opt}"
                [[ "$v" == "dhcp-option DNS "* ]] && servers+=" ${v#dhcp-option DNS }"
            done
        fi
        servers="${servers# }"
        if [[ -z "$servers" ]]; then
            echo "secops: o servidor não enviou DNS e /etc/secops/vpn-dns.conf não define VPN_DNS." >&2
            exit 1
        fi
        # shellcheck disable=SC2086
        resolvectl dns "$dev" $servers
        resolvectl domain "$dev" '~.'
        resolvectl default-route "$dev" yes
        resolvectl flush-caches
        [[ -z "${ifconfig_ipv6_local:-}" ]] && block_v6
        ;;
    down)
        resolvectl revert "$dev" 2>/dev/null || true
        unblock_v6
        ;;
esac
exit 0
EOF

    # Selecionador de menor latência (os caminhos vêm do instalador via sed abaixo)
    write_file /usr/local/bin/vpn-br-select 0750 <<'EOF'
#!/usr/bin/env bash
# vpn-br-select — escolhe, entre perfis .ovpn locais do Brasil, o de menor latência.
#
# Perfis: coloque seus .ovpn (VPNGate, provedor próprio) em
#   /etc/openvpn/client/profiles/br/          (qualquer nome), ou
#   /etc/openvpn/client/profiles/             (nome contendo br/brazil/brasil)
# Nenhum IP/endpoint é fixo no script: tudo vem dos seus arquivos.
# A config final vai para /etc/openvpn/br-auto.conf (lida por openvpn@br-auto.service).
#
# uso: sudo vpn-br-select [--dry-run] [--persist] [--stop]
set -euo pipefail

PROFILES=/etc/openvpn/client/profiles
DEST=/etc/openvpn/br-auto.conf
UNIT=openvpn@br-auto.service
HOOK=/etc/openvpn/client/scripts/secops-dns-updown.sh
dry=0; persist=0

[[ $EUID -eq 0 ]] || exec sudo -- "$0" "$@"
for a in "$@"; do
    case "$a" in
        --dry-run) dry=1 ;;
        --persist) persist=1 ;;
        --stop)    systemctl disable --now "$UNIT" 2>/dev/null || systemctl stop "$UNIT"; echo "VPN parada."; exit 0 ;;
        *) echo "uso: vpn-br-select [--dry-run] [--persist] [--stop]"; exit 2 ;;
    esac
done

# --- candidatos ---------------------------------------------------------------
mapfile -t files < <( { find "$PROFILES/br" -maxdepth 1 -type f -name '*.ovpn' 2>/dev/null
                        find "$PROFILES" -maxdepth 1 -type f -iname '*.ovpn' 2>/dev/null \
                          | grep -iE '(^|[^[:alpha:]])(br|bra|brazil|brasil)([^[:alpha:]]|$)' || true; } | sort -u )
((${#files[@]})) || { echo "Nenhum .ovpn do Brasil em $PROFILES[/br]." >&2; exit 1; }

# --- latência -----------------------------------------------------------------
tcp_ms() {  # tempo de conexão TCP em ms (vazio se falhar)
    local s e
    s=$(date +%s%N)
    timeout 3 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null || return 1
    e=$(date +%s%N); echo $(( (e - s) / 1000000 ))
}
icmp_ms() { # média ICMP em ms (vazio se falhar)
    local out
    out=$(ping -n -q -c 3 -W 1 "$1" 2>/dev/null) || return 1
    awk -F'[/ =]+' '/^rtt|^round-trip/ {printf "%.0f\n", $7}' <<<"$out"
}

best_ms=999999; best_file=""
printf '%-48s %-22s %s\n' PERFIL ENDPOINT LATENCIA
for f in "${files[@]}"; do
    read -r host port rproto < <(tr -d '\r' <"$f" | awk '$1=="remote"{print $2, ($3?$3:1194), $4; exit}')
    [[ -n "${host:-}" ]] || { echo "  ignorado (sem 'remote'): $f" >&2; continue; }
    proto="${rproto:-$(tr -d '\r' <"$f" | awk '$1=="proto"{print $2; exit}')}"
    proto="${proto:-udp}"; proto="${proto%%-*}"; proto="${proto%[46]}"
    ms=$(icmp_ms "$host" || true)
    [[ -z "$ms" && "$proto" == tcp ]] && ms=$(tcp_ms "$host" "$port" || true)
    if [[ -n "$ms" ]]; then lat="${ms} ms"; else lat="inalcançável"; fi
    printf '%-48s %-22s %s\n' "$(basename "$f")" "${host}:${port}/${proto}" "$lat"
    if [[ -n "$ms" && "$ms" -lt "$best_ms" ]]; then best_ms="$ms"; best_file="$f"; fi
done
[[ -n "$best_file" ]] || { echo "Nenhum endpoint respondeu (ICMP/TCP)." >&2; exit 1; }
echo; echo "Melhor: $(basename "$best_file") (${best_ms} ms)"
[[ $dry -eq 1 ]] && exit 0

# --- config final (perfil de terceiros é NÃO confiável: remove diretivas que executam código) ---
umask 077
{
    tr -d '\r' <"$best_file" | grep -viE '^[[:space:]]*(script-security|up|down|down-pre|up-restart|route-up|route-pre-down|tls-verify|ipchange|client-connect|client-disconnect|learn-address|auth-user-pass-verify|plugin|management|log|log-append|writepid|chroot|cd|daemon|setenv|setenv-safe)([[:space:]]|$)'
    echo
    echo "# --- injetado por vpn-br-select ---"
    echo "script-security 2"
    echo "up $HOOK"
    echo "down-pre"
    echo "down $HOOK"
    grep -qiE '^[[:space:]]*redirect-gateway' "$best_file" || echo "redirect-gateway def1"
} > "$DEST"
chmod 600 "$DEST"

systemctl restart "$UNIT"
[[ $persist -eq 1 ]] && systemctl enable "$UNIT"

for _ in $(seq 1 30); do
    dev=$(ip -o link show | awk -F': ' '$2 ~ /^(tun|tap)[0-9]+/ {print $2; exit}')
    [[ -n "${dev:-}" ]] && break; sleep 1
done
if [[ -z "${dev:-}" ]] || ! systemctl is-active --quiet "$UNIT"; then
    echo "Conexão não estabeleceu. Veja: journalctl -u $UNIT -n 50" >&2; exit 1
fi
echo "Conectado via ${dev}. DNS do túnel:"; resolvectl dns "$dev"
EOF
    log "vpn-br-select instalado em /usr/local/bin."
}

# ------------------------------------------------------------------------------
# 4. Agendamento: cron + auditoria
# ------------------------------------------------------------------------------
root_cron_auditoria() {
    titulo "[ROOT] cron + auditoria periódica"
    install -d -m 750 "$STATE_DIR" "$LOG_DIR"

    write_file /usr/local/sbin/secops-audit 0750 <<'EOF'
#!/usr/bin/env bash
# secops-audit [ports|daily|--accept-baseline]
#   ports  : compara portas em escuta com a baseline (rápido; roda a cada 15 min)
#   daily  : SUID/SGID + integridade dos arquivos de pacotes (rpm -Va)
# Anomalias viram "ALERT:" no journal (tag secops-audit) -> secops-monitor notifica.
set -uo pipefail
STATE=/var/lib/secops; LOGD=/var/log/secops
install -d -m 750 "$STATE" "$LOGD"
alert() { logger -t secops-audit -p auth.warning "ALERT: $*"; }

snapshot_ports() { ss -H -tuln | awk '{print $1, $5}' | sort -u; }
snapshot_suid()  { find / -xdev \( -path /proc -o -path /sys -o -path /home \) -prune -o \
                        -type f \( -perm -4000 -o -perm -2000 \) -print 2>/dev/null | sort -u; }

check_baseline() {  # nome, função-snapshot, rótulo
    local base="$STATE/$1.baseline" now new
    now="$(mktemp)"; "$2" > "$now"
    if [[ ! -f "$base" ]]; then install -m 640 "$now" "$base"; rm -f "$now"; return 0; fi
    new="$(comm -13 "$base" "$now" | head -n 5 | tr '\n' ';')"
    [[ -n "$new" ]] && alert "$3 novo(s): ${new}"
    rm -f "$now"
}

mode="${1:-ports}"
case "$mode" in
    ports) check_baseline ports snapshot_ports "porta(s) em escuta" ;;
    daily)
        check_baseline suid snapshot_suid "binário(s) SUID/SGID"
        rep="$LOGD/rpm-Va-$(date +%F).log"
        # Só arquivos NÃO-config com divergência de tamanho/digest/modo, fora de /etc e /var
        nice -n 19 ionice -c 3 rpm -Va --nomtime 2>/dev/null \
            | awk 'length($1)==9 && $1 ~ /[S5M]/ && length($2)>1 && $2 !~ /^\/(etc|var)\// && $2 !~ /__pycache__/' \
            > "$rep" || true
        n=$(wc -l < "$rep")
        [[ "$n" -gt 0 ]] && alert "${n} arquivo(s) de pacote divergente(s) (veja $rep)"
        find "$LOGD" -name 'rpm-Va-*.log' -mtime +30 -delete
        ;;
    --accept-baseline) rm -f "$STATE/ports.baseline" "$STATE/suid.baseline"
                       snapshot_ports > "$STATE/ports.baseline"
                       snapshot_suid  > "$STATE/suid.baseline"
                       echo "Baselines atualizadas." ;;
    *) echo "uso: secops-audit [ports|daily|--accept-baseline]"; exit 2 ;;
esac
EOF
    /usr/local/sbin/secops-audit ports      # cria baseline de portas se ainda não existe
    /usr/local/sbin/secops-audit daily || true

    write_file /etc/cron.d/secops-audit 0644 <<'EOF'
# Auditoria secops — complementa os timers do systemd (rkhunter, etckeeper)
# Gerado por 03-host-hardening-secops.sh
SHELL=/bin/bash
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

*/15 * * * *  root  /usr/local/sbin/secops-audit ports
30 4 * * *    root  /usr/local/sbin/secops-audit daily
EOF
    local svc
    if svc=$(detectar_servico cronie crond cron); then
        systemctl enable --now "${svc}.service"
        log "Daemon de cron ativo: ${svc}.service (jobs em /etc/cron.d/secops-audit)."
    else
        warn "Serviço de cron não encontrado: os jobs de /etc/cron.d NÃO vão rodar."
    fi
    warn "Cron não recupera execuções perdidas com a máquina desligada (os timers systemd têm Persistent=true)."
}

# ------------------------------------------------------------------------------
# 4. MAC: AppArmor + Landlock (e a questão do SELinux no openSUSE)
# ------------------------------------------------------------------------------
# SELinux x AppArmor no openSUSE:
#   O openSUSE suporta os dois, mas só UM pode ser o MAC "principal" (SELinux e
#   AppArmor são LSMs exclusivos no kernel; empilhá-los não é suportado). Trocar
#   de um para o outro exige reconfigurar a linha de comando do kernel e, no caso
#   do SELinux, rotular/desrotular todo o filesystem. Por isso, se o SELinux já
#   estiver ativo, este script o MANTÉM e não força AppArmor nem lsm=.
#   (Em distros sem política/userland SELinux oficial, como o Arch, forçá-lo
#   quebraria o boot — não é o caso aqui, mas a regra de não trocar às cegas vale.)
#
# Landlock: não há ativação global nem perfis. É uma API do kernel em que o
#   próprio programa (sandboxers, firejail recentes etc.) restringe seu acesso a
#   arquivos. Basta o LSM estar ativo — por isso entra em lsm=.
root_mac() {
    titulo "[ROOT] MAC — AppArmor e Landlock"

    if selinux_ativo; then
        warn "SELinux está ativo/configurado: mantido como MAC principal. AppArmor e a injeção de lsm= foram PULADOS."
        warn "Para trocar por AppArmor, faça-o conscientemente (selinux=0, desabilitar /etc/selinux/config) e reexecute."
    else
        local p
        for p in apparmor-parser apparmor-utils apparmor-profiles apparmor-abstractions; do
            zypper_install_alt "$p" || warn "  pacote ${p} indisponível."
        done
        unit_exists apparmor.service && {
            systemctl enable apparmor.service
            systemctl start apparmor.service || warn "apparmor.service não iniciou (normal até reiniciar com lsm=...apparmor)."
        }
        root_bootloader_lsm
        if [[ -f /etc/apparmor.d/firejail-default ]] && command -v apparmor_parser &>/dev/null; then
            apparmor_parser -r /etc/apparmor.d/firejail-default \
                && log "Perfil AppArmor firejail-default carregado." \
                || warn "Não foi possível carregar firejail-default (AppArmor ativo no kernel?)."
        fi
    fi

    if [[ -r /sys/kernel/security/lsm ]]; then
        log "LSMs ativos agora: $(cat /sys/kernel/security/lsm)"
        grep -qw landlock /sys/kernel/security/lsm || warn "Landlock ainda NÃO está ativo no kernel em execução."
    fi

    write_file /etc/sysctl.d/99-secops-hardening.conf <<'EOF'
# Hardening de kernel (gerado por 03-host-hardening-secops.sh)
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
kernel.unprivileged_bpf_disabled = 1
net.core.bpf_jit_harden = 2
fs.protected_symlinks = 1
fs.protected_hardlinks = 1
fs.protected_fifos = 2
fs.protected_regular = 2
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
EOF
    sysctl --system >/dev/null || warn "sysctl --system retornou avisos."
}

# Injeta lsm=... na configuração do bootloader em uso, se ausente.
root_bootloader_lsm() {
    local param="lsm=${LSM_LIST}" f

    if grep -qw 'lsm=' /proc/cmdline; then
        log "lsm= já presente na linha de comando em execução: nada a fazer."
        return 0
    fi

    if command -v sdbootutil &>/dev/null && [[ -f /etc/kernel/cmdline ]] && bootctl is-installed &>/dev/null; then
        f=/etc/kernel/cmdline
        if grep -q 'lsm=' "$f"; then log "lsm= já definido em $f (não alterado)."; return 0; fi
        cp -a "$f" "$f.secops.$(date +%s).bak"
        sed -i "1s|\$| ${param}|" "$f"
        log "lsm= adicionado em $f (systemd-boot)"
        sdbootutil update-all-entries || warn "Rode: sudo sdbootutil update-all-entries"
    elif [[ -f /etc/default/grub ]]; then
        f=/etc/default/grub
        if grep -q 'lsm=' "$f"; then log "lsm= já definido em $f (não alterado)."; return 0; fi
        cp -a "$f" "$f.secops.$(date +%s).bak"
        sed -i -E "s/^(GRUB_CMDLINE_LINUX_DEFAULT=(['\"])[^'\"]*)\2/\1 ${param}\2/" "$f"
        log "lsm= adicionado em $f (GRUB2)"
        grub2-mkconfig -o /boot/grub2/grub.cfg || warn "Rode: sudo grub2-mkconfig -o /boot/grub2/grub.cfg"
    else
        warn "Bootloader não reconhecido. Adicione manualmente à linha de comando do kernel:"
        warn "  ${param}"
        return 0
    fi
    warn "Reinicie para ativar os LSMs (confira depois com: cat /sys/kernel/security/lsm)."
}

# ------------------------------------------------------------------------------
# 4. Wayland: validação de portais (parte root)
# ------------------------------------------------------------------------------
root_wayland_validacao() {
    titulo "[ROOT] Wayland — validação do xdg-desktop-portal"
    rpm -q xdg-desktop-portal &>/dev/null || erro "xdg-desktop-portal ausente."

    local backends=() b
    for b in gnome kde gtk hyprland wlr cosmic lxqt; do
        rpm -q "xdg-desktop-portal-${b}" &>/dev/null && backends+=("$b")
    done
    if ((${#backends[@]})); then
        log "Backends de portal instalados: ${backends[*]}"
    else
        warn "Nenhum backend xdg-desktop-portal-* instalado: screenshots/screencast/atalhos"
        warn "globais não passam pelo portal. Instale o do seu desktop (gnome/kde/hyprland/wlr)."
    fi
    compgen -G "/usr/share/xdg-desktop-portal/portals/*.portal" >/dev/null \
        && log "Arquivos *.portal encontrados." \
        || warn "Sem arquivos *.portal em /usr/share/xdg-desktop-portal/portals/."

    command -v Xwayland &>/dev/null && warn "Xwayland presente: apps X11 legados podem se espionar entre si (ver bloco do usuário)."
    return 0
}

# ------------------------------------------------------------------------------
# 5. Logs: journald + fail2ban
# ------------------------------------------------------------------------------
root_journald_fail2ban() {
    titulo "[ROOT] journald persistente + fail2ban"

    write_file /etc/systemd/journald.conf.d/10-secops.conf <<'EOF'
[Journal]
Storage=persistent
SystemMaxUse=1G
SystemKeepFree=1G
SystemMaxFileSize=128M
MaxRetentionSec=3month
Compress=yes
EOF
    local changed=$FILE_CHANGED
    install -d -m 2755 /var/log/journal
    systemd-tmpfiles --create --prefix=/var/log/journal || true
    [[ "$changed" -eq 1 ]] && systemctl restart systemd-journald
    journalctl --flush || true
    log "Journal persistente em /var/log/journal (SystemMaxUse=1G, retenção 3 meses)."

    # O openSUSE não grava logs de auth em arquivo por padrão: o fail2ban precisa
    # do backend systemd, que depende do módulo python 'systemd'.
    local sshd_enabled=true backend=systemd
    if ! python3 -c 'import systemd.journal' &>/dev/null; then
        warn "Módulo python 'systemd' ausente: jail sshd criada DESABILITADA (sem journal, o fail2ban não lê o sshd)."
        sshd_enabled=false; backend=auto
    fi
    write_file /etc/fail2ban/jail.d/10-secops.local <<EOF
# Gerado por 03-host-hardening-secops.sh
[DEFAULT]
backend   = ${backend}
banaction = ufw
bantime   = 1h
findtime  = 10m
maxretry  = 5
ignoreip  = 127.0.0.1/8 ::1

[sshd]
enabled = ${sshd_enabled}
EOF
    fail2ban-client -t >/dev/null 2>&1 || warn "fail2ban-client -t acusou erro de configuração; revise /etc/fail2ban."
    systemctl enable --now fail2ban.service
    log "fail2ban ativo (ban via UFW)."
}

# ------------------------------------------------------------------------------
# 5. Monitor de logs em tempo real + notify-send
# ------------------------------------------------------------------------------
root_monitor() {
    titulo "[ROOT] secops-monitor — alertas desktop em tempo real"
    install -d -m 755 "$(dirname "$MONITOR_PY")"

    write_file "$MONITOR_PY" 0755 <<'PYEOF'
#!/usr/bin/env python3
"""secops-monitor: consome `journalctl -f -o json`, filtra eventos críticos e
dispara notificações na sessão gráfica via notify-send.

Roda como o usuário da sessão (User= no unit) com o grupo systemd-journal;
resolve XDG_RUNTIME_DIR e DBUS_SESSION_BUS_ADDRESS pelo uid. Se a sessão ainda
não existe (boot, antes do login), enfileira alertas e entrega depois.
Somente biblioteca padrão.
"""
import html
import json
import os
import queue
import re
import signal
import subprocess
import threading
import time
from collections import deque

COOLDOWN_S = 60       # silêncio para eventos idênticos
MAX_PENDING = 50      # alertas guardados enquanto não há sessão gráfica
MAX_BODY = 220
SELF_IDENT = "secops-monitor"
I = re.I

RULES = [
    {"name": "sudo", "title": "Falha de autenticação (sudo)", "urgency": "critical",
     "idents": {"sudo"},
     "re": re.compile(r"authentication failure|incorrect password attempt|NOT in sudoers|"
                      r"command not allowed|account validation failure", I)},
    {"name": "su", "title": "Falha de autenticação (su)", "urgency": "critical",
     "idents": {"su", "su-l"},
     "re": re.compile(r"authentication failure|FAILED SU|incorrect password", I)},
    {"name": "ssh", "title": "Falha de login SSH", "urgency": "critical",
     "idents": {"sshd", "sshd-session"},
     "re": re.compile(r"Failed password|Invalid user|authentication failure|"
                      r"maximum authentication attempts|Failed publickey", I)},
    {"name": "apparmor", "title": "AppArmor: acesso negado", "urgency": "critical",
     "idents": {"kernel", "audit"},
     "re": re.compile(r'apparmor="DENIED"', I)},
    {"name": "selinux", "title": "SELinux: acesso negado (AVC)", "urgency": "critical",
     "idents": {"kernel", "audit", "setroubleshoot"},
     "re": re.compile(r"avc:\s+denied", I)},
    {"name": "seccomp", "title": "Violação de sandbox (seccomp)", "urgency": "critical",
     "idents": {"kernel", "audit"},
     "re": re.compile(r"audit:.*type=1326|type=SECCOMP", I)},
    {"name": "firejail", "title": "Firejail: evento de sandbox", "urgency": "critical",
     "idents": {"firejail"},
     "re": re.compile(r"violation|blocked|denied|attempt|seccomp", I)},
    {"name": "fail2ban", "title": "fail2ban: IP banido", "urgency": "normal",
     "idents": {"fail2ban-server", "fail2ban"},
     "re": re.compile(r"\]\s+Ban\s", I)},
    {"name": "audit", "title": "Auditoria: mudança detectada (rede/portas/integridade)",
     "urgency": "critical", "idents": {"secops-audit"},
     "re": re.compile(r"ALERT", I)},
    {"name": "promisc", "title": "Interface em modo promíscuo", "urgency": "low",
     "idents": {"kernel"},
     "re": re.compile(r"entered promiscuous mode", I)},
]

_last_sent = {}


def log(msg):
    print(msg, flush=True)   # stdout -> journal (SyslogIdentifier=secops-monitor)


def field(entry, key):
    v = entry.get(key, "")
    if isinstance(v, list):   # journald serializa dados binários como lista de bytes
        try:
            v = bytes(v).decode("utf-8", "replace")
        except Exception:
            v = str(v)
    return v if isinstance(v, str) else str(v)


class Notifier:
    def __init__(self):
        self.uid = os.getuid()
        self.pending = deque(maxlen=MAX_PENDING)

    def _env(self):
        xdg = "/run/user/%d" % self.uid
        bus = xdg + "/bus"
        if not os.path.exists(bus):
            return None
        env = dict(os.environ)
        env["XDG_RUNTIME_DIR"] = xdg
        env["DBUS_SESSION_BUS_ADDRESS"] = "unix:path=" + bus
        return env

    def _send(self, title, body, urgency):
        env = self._env()
        if env is None:
            return False
        cmd = ["notify-send", "--app-name=SecOps", "--urgency=" + urgency,
               "--icon=dialog-warning", "--expire-time=" + ("0" if urgency == "critical" else "15000"),
               "--", title, html.escape(body)]
        try:
            r = subprocess.run(cmd, env=env, timeout=5, check=False,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return r.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            return False

    def notify(self, title, body, urgency):
        if not self._send(title, body, urgency):
            self.pending.append((title, body, urgency))

    def flush(self):
        while self.pending and self._env() is not None:
            item = self.pending.popleft()
            if not self._send(*item):
                self.pending.appendleft(item)
                break


def evaluate(entry, notifier):
    ident = field(entry, "SYSLOG_IDENTIFIER") or field(entry, "_COMM")
    if ident == SELF_IDENT or field(entry, "_SYSTEMD_UNIT") == "secops-monitor.service":
        return   # evita laço de realimentação
    msg = field(entry, "MESSAGE")
    if not msg:
        return
    for rule in RULES:
        if rule["idents"] and ident not in rule["idents"]:
            continue
        if not rule["re"].search(msg):
            continue
        key = rule["name"] + "|" + re.sub(r"\d+", "#", msg)[:100]
        now = time.monotonic()
        if now - _last_sent.get(key, -1e9) < COOLDOWN_S:
            return
        _last_sent[key] = now
        if len(_last_sent) > 2000:
            for k in [k for k, t in _last_sent.items() if now - t > COOLDOWN_S]:
                del _last_sent[k]
        body = msg if len(msg) <= MAX_BODY else msg[:MAX_BODY - 1] + "…"
        log("ALERTA [%s] %s" % (rule["name"], body))
        notifier.notify(rule["title"], body, rule["urgency"])
        return


def follow(q, stop, holder):
    """Thread leitora: reinicia o journalctl se ele cair, retomando pelo cursor."""
    cursor = None
    while not stop.is_set():
        cmd = ["journalctl", "-f", "-o", "json", "--no-pager"]
        cmd += ["--after-cursor=" + cursor] if cursor else ["-n", "0"]
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, errors="replace")
        except OSError as exc:
            log("falha ao iniciar journalctl: %s" % exc)
            time.sleep(5)
            continue
        holder["proc"] = proc
        for line in proc.stdout:
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            cursor = entry.get("__CURSOR", cursor)
            q.put(entry)
        proc.wait()
        if not stop.is_set():
            log("journalctl encerrou (rc=%s); reiniciando em 2s" % proc.returncode)
            time.sleep(2)


def main():
    stop = threading.Event()
    holder = {}
    q = queue.Queue()
    notifier = Notifier()

    def on_term(_sig, _frm):
        stop.set()
        p = holder.get("proc")
        if p:
            p.terminate()

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGINT, on_term)

    threading.Thread(target=follow, args=(q, stop, holder), daemon=True).start()
    log("secops-monitor ativo (uid=%d, %d regras)" % (notifier.uid, len(RULES)))
    while not stop.is_set():
        try:
            entry = q.get(timeout=5)
        except queue.Empty:
            notifier.flush()
            continue
        evaluate(entry, notifier)
        notifier.flush()


if __name__ == "__main__":
    main()
PYEOF

    # Roda como o usuário da sessão (privilégio mínimo); lê o journal via grupo.
    # ProtectHome=yes NÃO é usado: ele esconderia /run/user (socket D-Bus).
    write_file /etc/systemd/system/secops-monitor.service <<EOF
[Unit]
Description=SecOps: monitor de logs em tempo real com alertas desktop
After=systemd-journald.service

[Service]
Type=simple
User=${TARGET_USER}
SupplementaryGroups=systemd-journal
ExecStart=/usr/bin/python3 ${MONITOR_PY}
Restart=always
RestartSec=3
SyslogIdentifier=secops-monitor
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=
ProtectSystem=strict
InaccessiblePaths=/home /root
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
SystemCallFilter=@system-service

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable secops-monitor.service
    systemctl restart secops-monitor.service
    sleep 1
    systemctl is-active --quiet secops-monitor.service \
        && log "secops-monitor.service ativo." \
        || warn "secops-monitor não ficou ativo: journalctl -u secops-monitor -n 50"
}

# ==============================================================================
#                          BLOCO USUÁRIO ($TARGET_USER)
# ==============================================================================

user_aliases() {
    titulo "[USER] Aliases de segurança (bash + zsh)"
    local cfgdir="${TARGET_HOME}/.config/secops" f="${TARGET_HOME}/.config/secops/aliases.sh"

    as_user install -d -m 700 "$cfgdir" "${TARGET_HOME}/.quarantine" "${TARGET_HOME}/.quarantine/clamav"

    as_user tee "$f" >/dev/null <<'EOF'
# Aliases/funções de segurança — gerado por 03-host-hardening-secops.sh
# Funciona em bash e zsh.

# --- ClamAV -------------------------------------------------------------------
alias clam-quick='clamscan -i --max-filesize=100M "$HOME/Downloads" "$HOME/.cache"'
# Recursivo: infectados são MOVIDOS para a quarentena (reversível)
alias clam-deep='clamscan -r -i --move="$HOME/.quarantine/clamav" "$HOME"'
# DESTRUTIVO: apaga infectados. Use só se tiver certeza.
alias clam-purge='clamscan -r -i --remove=yes'
# Atualização manual (para o serviço, que mantém lock na base, e o religa)
clam-update() {
    sudo systemctl stop __FRESH_SVC__.service \
      && sudo freshclam; sudo systemctl start __FRESH_SVC__.service
}

# --- Firejail -----------------------------------------------------------------
# Programa suspeito: sem rede, HOME vazio, sem X11, só Wayland
alias jail='sandbox-run'
alias jail-net='sandbox-run --net'
# Shell descartável: sem rede, HOME vazio
alias jail-shell='sandbox-run bash'

# --- VPN / auditoria -----------------------------------------------------------
alias vpn-br='sudo vpn-br-select'
alias vpn-off='sudo vpn-br-select --stop'
alias secops-status='systemctl --no-pager status secops-monitor ufw fail2ban apparmor __FRESH_SVC__'
EOF
    as_user sed -i "s/__FRESH_SVC__/${FRESH_SVC}/g" "$f"

    local block='[ -r "$HOME/.config/secops/aliases.sh" ] && . "$HOME/.config/secops/aliases.sh"'
    user_ensure_block "${TARGET_HOME}/.bashrc" "secops-aliases" "$block"
    user_ensure_block "${TARGET_HOME}/.zshrc"  "secops-aliases" "$block"
    log "Aliases ativos em novos shells (ou: source ~/.config/secops/aliases.sh)."
}

user_wayland_env() {
    titulo "[USER] Wayland — preferir Wayland nativo (reduz uso de XWayland)"
    # environment.d é lido pelo systemd --user: vale para toda a sessão (relogin).
    as_user install -d -m 700 "${TARGET_HOME}/.config/environment.d"
    as_user tee "${TARGET_HOME}/.config/environment.d/50-secops-wayland.conf" >/dev/null <<'EOF'
# Força toolkits a usar Wayland; "x11" só como fallback explícito onde indispensável.
# Menos apps em XWayland = menos superfície de keylogging/sniffing entre janelas X11.
GDK_BACKEND=wayland,x11
QT_QPA_PLATFORM=wayland;xcb
SDL_VIDEODRIVER=wayland
MOZ_ENABLE_WAYLAND=1
ELECTRON_OZONE_PLATFORM_HINT=wayland
_JAVA_AWT_WM_NONREPARENTING=1
EOF
    log "Arquivo environment.d criado (efeito após novo login)."
}

user_xwayland_restricoes() {
    titulo "[USER] Wayland — restringir XWayland"
    local bus="/run/user/${TARGET_UID}/bus"

    # GNOME/Mutter: impede que clientes X11 façam grabs globais
    if [[ -S "$bus" ]] && as_user_session gsettings list-schemas 2>/dev/null | grep -qx org.gnome.mutter.wayland; then
        if as_user_session gsettings list-keys org.gnome.mutter.wayland 2>/dev/null | grep -qx xwayland-allow-grabs; then
            as_user_session gsettings set org.gnome.mutter.wayland xwayland-allow-grabs false \
                && log "GNOME: xwayland-allow-grabs=false"
        fi
    else
        log "GNOME/Mutter não detectado (ou sem sessão ativa) — nada a aplicar via gsettings."
    fi

    cat <<'EOF'
  Diretrizes (aplicar conforme o seu compositor):
   • KDE Plasma >= 6.1: em Configurações > Teclado > Avançado, limite a leitura de teclas
     por apps X11 legados (opção "Nunca"/"Somente Meta").
   • Sway: 'xwayland disable' no config se não precisa de X11; Hyprland: 'xwayland { enabled = false }'.
   • Apps X11 que precisarem rodar: sob 'sandbox-run' (x11 none => sem acesso ao socket X11).
   • Evite 'xhost +' e DISPLAY exportado para serviços; prefira portais (screencast/atalhos).
EOF
}

# ==============================================================================
# VALIDAÇÃO PÓS-EXECUÇÃO (impressa no final)
# ==============================================================================

imprimir_validacao() {
    titulo "Comandos de validação pós-execução"
    cat <<'EOF'
# 1) LSMs ativos no kernel (após reiniciar)
#    esperado com AppArmor: landlock,lockdown,yama,integrity,apparmor,bpf
#    (se o SELinux estava ativo, ele foi mantido: 'sestatus' e 'cat /sys/kernel/security/lsm')
cat /sys/kernel/security/lsm
grep -o 'lsm=[^ ]*' /proc/cmdline
sudo aa-status                       # perfis AppArmor carregados/enforce

# 2) Firewall
sudo ufw status verbose              # deny (incoming), allow (outgoing), deny (routed)
systemctl is-enabled ufw && systemctl is-active ufw
systemctl is-enabled firewalld       # deve estar masked/disabled

# 3) Serviços de segurança
systemctl status secops-monitor fail2ban apparmor --no-pager
systemctl status freshclam --no-pager         # (ou clamav-freshclam, conforme o seu sistema)
systemctl list-timers 'secops-*' etckeeper.timer
sudo etckeeper vcs log --oneline | head
sudo fail2ban-client status
rpm -q --whatprovides /usr/lib/zypp/plugins/commit/secops-hooks 2>/dev/null; ls /usr/lib/zypp/plugins/commit/

# 4) Teste de disparo do alerta (deve aparecer uma notificação no desktop em ~1 s)
logger -t secops-audit -p auth.warning "ALERT: teste de alerta do secops-monitor"
logger -t sudo -p auth.warning "pam_unix(sudo:auth): authentication failure; teste"
journalctl -u secops-monitor -n 5 --no-pager

# 5) Sandbox (deve abrir sem rede e sem seu HOME; sem DISPLAY X11)
sandbox-run bash -c 'echo "DISPLAY=[$DISPLAY]"; ls ~; ping -c1 -W1 127.0.0.1 || echo "sem rede (ok)"'

# 6) VPN e vazamento de DNS
sudo vpn-br-select --dry-run         # só mede latência
sudo vpn-br-select                   # conecta ao BR mais rápido (--persist para boot)
systemctl status openvpn@br-auto --no-pager
ip -br a show type tun
resolvectl status                    # o link tun* deve ter DNS e "DNS Domain: ~." (Default Route: yes)
resolvectl query example.org         # "via ... tun0" = consulta saiu pelo túnel
sudo tcpdump -ni <interface-fisica> port 53   # em outro terminal: NÃO deve aparecer tráfego DNS
ip -6 route | grep unreachable       # bloqueio v6 ativo se o túnel não tem IPv6
EOF
}

# ==============================================================================
# MAIN
# ==============================================================================

main() {
    if [[ $EUID -ne 0 ]]; then
        echo "[ERRO] Execute como root: sudo $0" >&2
        exit 1
    fi
    iniciar_log
    echo "=== 03-host-hardening-secops.sh (openSUSE) — início $(date '+%F %T') | host $(hostname) ==="

    detectar_sistema
    resolver_usuario_alvo

    # ---------------- BLOCO ROOT ----------------
    root_instalar_pacotes
    root_firewall
    root_zypp_hooks
    root_etckeeper
    root_rkhunter
    root_clamav
    root_firejail
    root_vpn
    root_cron_auditoria
    root_mac
    root_wayland_validacao
    root_journald_fail2ban
    root_monitor

    # ---------------- BLOCO USUÁRIO ----------------
    user_aliases
    user_wayland_env
    user_xwayland_restricoes

    imprimir_validacao
    titulo "Concluído"
    log "Log desta execução: ${LOG_FILE}"
    warn "REINICIE para ativar lsm= (se aplicado) e as variáveis do environment.d."
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
