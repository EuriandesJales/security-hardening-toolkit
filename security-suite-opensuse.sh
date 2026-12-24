#!/usr/bin/env bash

# ==============================================================================
# Security Suite - Instalação e Configuração Automática  v2.0 (openSUSE)
# Suporte: openSUSE Tumbleweed (e Leap/Slowroll, com ressalvas de nomes de pacote)
#
# USO:
#   chmod +x security-suite-opensuse.sh
#   sudo ./security-suite-opensuse.sh
#
# LOG:
#   Um arquivo de log com timestamp é criado na pasta de execução do script:
#   security_suite_<YYYY-MM-DD_HH-MM-SS>.log   (permissão 600: só root lê)
#
# DIFERENÇAS EM RELAÇÃO À VERSÃO DEBIAN/ARCH:
#   • O openSUSE usa firewalld por padrão → ele é desativado para o UFW assumir
#   • O daemon de cron pode não estar instalado → é instalado e habilitado
#     (sem ele, os arquivos em /etc/cron.d simplesmente nunca rodam)
#   • Nomes de serviços/pacotes diferentes → detectados dinamicamente
#   • ClamTk (GUI) vem do Flatpak; o gufw (precisa controlar o ufw do host) é nativo
# ==============================================================================

set -euo pipefail

# ==============================================================================
# CONFIGURAÇÃO DE LOG
# Cria o arquivo na pasta de onde o script é chamado.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TIMESTAMP="$(date '+%Y-%m-%d_%H-%M-%S')"
LOG_FILE="${SCRIPT_DIR}/security_suite_${TIMESTAMP}.log"

FLATHUB_URL="https://dl.flathub.org/repo/flathub.flatpakrepo"

# Encerramento: registra o código de saída e o caminho do log
cleanup() {
    local exit_code=$?
    echo ""
    if [[ $exit_code -ne 0 ]]; then
        echo "[$(date '+%Y-%m-%d %H:%M:%S')] [ERRO] Script encerrado com código de saída: ${exit_code}" | \
            tee >(sed 's/\x1b\[[0-9;]*m//g' >> "$LOG_FILE") >/dev/null
    fi
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [INFO] Log salvo em: ${LOG_FILE}"
}

# Redireciona stdout+stderr para o terminal (com cores) e para o log (sem ANSI).
# O log pode conter hostname e caminhos, então é criado com permissão 600.
iniciar_log() {
    install -m 600 /dev/null "$LOG_FILE"
    exec > >(tee >(sed 's/\x1b\[[0-9;]*m//g' >> "$LOG_FILE")) 2>&1
    trap cleanup EXIT
}

# ==============================================================================
# CORES / HELPERS DE OUTPUT
# ==============================================================================

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

_ts()    { date '+%Y-%m-%d %H:%M:%S'; }
log()    { echo -e "${GREEN}[$(_ts)] [INFO]${NC}   $1"; }
warn()   { echo -e "${YELLOW}[$(_ts)] [AVISO]${NC}  $1"; }
erro()   { echo -e "${RED}[$(_ts)] [ERRO]${NC}   $1"; exit 1; }
titulo() { echo -e "\n${BLUE}[$(_ts)] ========== $1 ==========${NC}"; }
passo()  { echo -e "${CYAN}[$(_ts)] [PASSO]${NC}  $1"; }

cabecalho_log() {
    echo "============================================================"
    echo " Security Suite v2.0 (openSUSE) — Log de Execução"
    echo " Início : $(date '+%Y-%m-%d %H:%M:%S')"
    echo " Usuário: ${SUDO_USER:-${USER:-root}}"
    echo " Host   : $(hostname)"
    echo " Log    : ${LOG_FILE}"
    echo "============================================================"
}

# ==============================================================================
# DETECÇÃO DA DISTRIBUIÇÃO
# ==============================================================================

DISTRO_NOME=""

detectar_sistema() {
    titulo "Detectando distribuição"

    [[ -f /etc/os-release ]] || erro "/etc/os-release não encontrado. Distribuição não detectada."

    # shellcheck source=/dev/null
    . /etc/os-release
    DISTRO_NOME="${PRETTY_NAME:-${ID:-desconhecida}}"

    if [[ "${ID:-}" != opensuse* && "${ID_LIKE:-}" != *suse* ]]; then
        erro "Distribuição não suportada: ${DISTRO_NOME} (este script é só para openSUSE)."
    fi
    command -v zypper &>/dev/null || erro "zypper não encontrado."

    log "Distribuição detectada: ${DISTRO_NOME}"
    if [[ "${ID:-}" != "opensuse-tumbleweed" ]]; then
        warn "Pensado para Tumbleweed; em outras variantes alguns pacotes podem ter outro nome."
    fi

    # Aviso útil para a tela de login: com SELinux ativo, o clamd pode ser negado
    if command -v getenforce &>/dev/null && [[ "$(getenforce 2>/dev/null)" == "Enforcing" ]]; then
        warn "SELinux em Enforcing: se o clamd não iniciar ou o scan for negado, veja:"
        warn "  sudo ausearch -m avc -ts recent"
    fi
}

# ==============================================================================
# HELPERS DE PACOTES (zypper, não interativo)
# ==============================================================================

# Em conflito, o modo --non-interactive responde "não" e falha, em vez de
# aceitar troca de fornecedor ou remoção de pacote sem você ver.
zypper_install() {
    zypper --non-interactive install --auto-agree-with-licenses "$@"
}

# zypper info retorna 104 quando o pacote não existe nos repositórios
pkg_disponivel() {
    zypper --non-interactive --quiet info "$1" &>/dev/null
}

# Instala o primeiro candidato disponível de "a|b|c".
# Retorno: 0 = instalado | 1 = falhou | 2 = nenhum candidato existe
zypper_install_alt() {
    local spec="$1" cand escolhido=""
    local -a candidatos
    IFS='|' read -ra candidatos <<< "$spec"
    for cand in "${candidatos[@]}"; do
        if pkg_disponivel "$cand"; then escolhido="$cand"; break; fi
    done
    [[ -z "$escolhido" ]] && return 2

    if zypper_install "$escolhido"; then
        log "  ✔ ${escolhido}"
        return 0
    fi
    warn "  ✘ Falha ao instalar ${escolhido}."
    return 1
}

# Devolve o nome do primeiro serviço systemd existente entre os candidatos
detectar_servico() {
    local cand
    for cand in "$@"; do
        if systemctl list-unit-files "${cand}.service" --no-legend 2>/dev/null | grep -q "^${cand}.service"; then
            echo "$cand"
            return 0
        fi
    done
    return 1
}

# ==============================================================================
# LISTAS DE PACOTES (itens "a|b" = nomes alternativos)
# ==============================================================================

# Obrigatórios: se faltar algum, o script para
pacotes_obrigatorios=(
    "ufw"                       # Firewall simplificado
    "clamav"                    # Antivírus (inclui clamd e freshclam)
    "gpg2|gnupg2|gnupg"         # GnuPG (o nome varia no openSUSE)
    "openvpn"                   # Cliente/servidor VPN
    "cron|cronie"               # Daemon de cron: SEM ELE os scans agendados não rodam
)

# Opcionais: se faltar, só avisa. As seções dependentes são puladas.
pacotes_opcionais=(
    "rkhunter"                  # Detecção de rootkits (pode não estar no repositório oficial)
    "chkrootkit"                # Idem
    "firejail"                  # Sandbox de aplicativos (binário setuid root)
    "gufw"                      # GUI do ufw — nativo, pois precisa controlar o ufw do host
    "flatpak"                   # Necessário para o ClamTk
    "NetworkManager-openvpn"    # Importar .ovpn pelo NetworkManager
    "NetworkManager-openvpn-gnome" # Integração gráfica (GNOME/Budgie)
)

# ==============================================================================
# INSTALAÇÃO DE PACOTES
# ==============================================================================

instalar() {
    titulo "Instalando pacotes via zypper — ${DISTRO_NOME}"

    passo "Atualizando metadados dos repositórios..."
    zypper --non-interactive refresh || warn "Falha ao atualizar metadados. Prosseguindo com o cache."

    warn "Tumbleweed deve ser atualizado em bloco (zypper dup). Se não fez isso hoje,"
    warn "considere cancelar, rodar 'sudo zypper dup', reiniciar e executar de novo."

    passo "Instalando pacotes obrigatórios..."
    local spec rc
    for spec in "${pacotes_obrigatorios[@]}"; do
        rc=0; zypper_install_alt "$spec" || rc=$?
        if [[ "$rc" -eq 2 ]]; then
            erro "Pacote obrigatório não encontrado nos repositórios: ${spec}"
        elif [[ "$rc" -ne 0 ]]; then
            erro "Falha ao instalar pacote obrigatório: ${spec}"
        fi
    done

    passo "Instalando pacotes opcionais..."
    for spec in "${pacotes_opcionais[@]}"; do
        rc=0; zypper_install_alt "$spec" || rc=$?
        [[ "$rc" -eq 2 ]] && warn "  '${spec}' não está nos repositórios — pulando."
    done

    log "Instalação de pacotes concluída."
}

# ==============================================================================
# UFW - Firewall
# O openSUSE usa firewalld por padrão. Dois gerenciadores de firewall ao mesmo
# tempo se atropelam, então o firewalld é desativado e mascarado.
# Para reverter: systemctl unmask firewalld && systemctl enable --now firewalld
# ==============================================================================

configurar_ufw() {
    titulo "Configurando UFW (Firewall)"

    if systemctl list-unit-files firewalld.service --no-legend 2>/dev/null | grep -q '^firewalld.service'; then
        if systemctl is-enabled firewalld &>/dev/null || systemctl is-active firewalld &>/dev/null; then
            warn "firewalld detectado. Desativando e mascarando para o UFW assumir..."
            systemctl disable --now firewalld
            systemctl mask firewalld
            log "firewalld desativado e mascarado."
        fi
    fi

    passo "Habilitando UFW no boot..."
    systemctl enable ufw
    log "UFW configurado para iniciar com o sistema."

    passo "Definindo políticas padrão..."
    ufw default deny incoming
    ufw default allow outgoing

    # O original sempre liberava SSH. Num desktop sem sshd isso abre a porta 22
    # à toa; aqui a regra só é criada se o sshd estiver ativo ou habilitado.
    if systemctl is-active sshd &>/dev/null || systemctl is-enabled sshd &>/dev/null; then
        passo "sshd ativo — adicionando regra SSH..."
        ufw allow ssh
        warn "Regra SSH adicionada — acesso remoto preservado."
    else
        log "sshd não está ativo nem habilitado — regra SSH NÃO adicionada."
    fi

    passo "Ativando UFW..."
    ufw --force enable
    log "UFW ativado com sucesso."

    log "Status atual do UFW:"
    ufw status verbose

    if command -v docker &>/dev/null; then
        warn "Docker detectado: portas publicadas (-p) passam POR FORA das regras do UFW."
        warn "Para restringir, publique em 127.0.0.1 (ex.: -p 127.0.0.1:8080:80)."
    fi
}

# ==============================================================================
# CRON — o daemon precisa estar ativo para /etc/cron.d funcionar
# ==============================================================================

configurar_cron_daemon() {
    titulo "Garantindo o daemon de cron"

    local svc
    if svc=$(detectar_servico cron crond); then
        systemctl enable --now "$svc"
        log "Daemon de cron ativo: ${svc}.service"
    else
        warn "Serviço de cron não encontrado (cron/crond). Os scans agendados NÃO vão rodar."
        warn "Verifique com: systemctl list-unit-files | grep -i cron"
    fi
}

# ==============================================================================
# ClamAV - Antivírus
# No openSUSE os nomes dos serviços podem diferir (freshclam / clamav-freshclam;
# clamd / clamav-daemon). A detecção dinâmica cobre as variantes.
# ==============================================================================

configurar_clamav() {
    titulo "Configurando ClamAV (Antivírus)"

    # ── Configs de exemplo ───────────────────────────────────────────────────
    # Alguns pacotes trazem a linha "Example" ativa, que faz o ClamAV recusar
    # a configuração até ser comentada.
    local conf
    for conf in /etc/clamd.conf /etc/freshclam.conf /etc/clamav/clamd.conf /etc/clamav/freshclam.conf; do
        if [[ -f "$conf" ]] && grep -q '^Example' "$conf"; then
            sed -i 's/^Example/#Example/' "$conf"
            log "Linha 'Example' comentada em ${conf}"
        fi
    done

    # ── Detecção dinâmica dos serviços ───────────────────────────────────────
    passo "Detectando serviços do ClamAV..."
    local svc_daemon="" svc_fresh=""
    svc_daemon=$(detectar_servico clamd clamav-daemon clamav) || true
    svc_fresh=$(detectar_servico clamav-freshclam freshclam) || true

    if [[ -n "$svc_daemon" ]]; then
        log "Serviço daemon detectado: ${svc_daemon}.service"
    else
        warn "Serviço ClamAV daemon não encontrado (clamd / clamav-daemon / clamav)."
        warn "Verifique com: systemctl list-unit-files | grep -i clam"
    fi
    if [[ -n "$svc_fresh" ]]; then
        log "Serviço de atualização detectado: ${svc_fresh}.service"
    else
        warn "Serviço do freshclam não encontrado — atualizações automáticas desativadas."
    fi

    # ── Atualização da base de dados ─────────────────────────────────────────
    passo "Atualizando base de dados de vírus (freshclam)..."
    [[ -n "$svc_fresh" ]] && systemctl stop "$svc_fresh" 2>/dev/null || true
    if freshclam; then
        log "Base de dados do ClamAV atualizada."
    else
        warn "freshclam falhou (rede, limite do mirror ou config). O scan diário vai falhar sem base."
    fi

    # ── Freshclam (atualizações automáticas) ─────────────────────────────────
    if [[ -n "$svc_fresh" ]]; then
        passo "Ativando serviço ${svc_fresh}..."
        systemctl enable "$svc_fresh"
        systemctl start  "$svc_fresh" || warn "Não foi possível iniciar ${svc_fresh}."
        log "Serviço de atualização automática habilitado."
    fi

    # ── Daemon principal ─────────────────────────────────────────────────────
    if [[ -n "$svc_daemon" ]]; then
        passo "Ativando daemon do ClamAV (${svc_daemon})..."
        systemctl enable "$svc_daemon"
        if systemctl start "$svc_daemon"; then
            log "ClamAV daemon (${svc_daemon}) ativo."
        else
            warn "O daemon não iniciou. Veja: journalctl -u ${svc_daemon} -n 50"
        fi
    fi

    # ── Cron: scan diário às 02:00 ───────────────────────────────────────────
    local CRON_FILE="/etc/cron.d/clamav-scan-diario"
    passo "Agendando scan diário em ${CRON_FILE}..."
    mkdir -p /var/log/clamav

    # nice/ionice: o scan completo não deve travar o notebook se rodar com ele em uso.
    # Para excluir mais pastas, acrescente --exclude-dir='^/caminho' (ex.: HD de jogos).
    cat > "$CRON_FILE" <<'EOF'
# ClamAV — scan completo diário às 02:00
# Gerado por security-suite-opensuse.sh
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin

0 2 * * *  root  nice -n 19 ionice -c 3 clamscan -r / \
    --exclude-dir='^/sys' \
    --exclude-dir='^/proc' \
    --exclude-dir='^/dev'  \
    --exclude-dir='^/run'  \
    -l /var/log/clamav/scan_diario.log \
    --remove=no
EOF
    chmod 644 "$CRON_FILE"
    log "Scan diário agendado para 02:00 → /var/log/clamav/scan_diario.log"
    warn "Cron não recupera execuções perdidas: com o notebook desligado às 02:00, o scan não roda."
}

# ==============================================================================
# RKHunter + CHKRootkit - Detecção de Rootkits
# Ambos são opcionais no openSUSE (podem não estar nos repositórios oficiais).
# ==============================================================================

configurar_rootkit_scan() {
    titulo "Configurando RKHunter + CHKRootkit"

    local tem_rkh=false tem_chk=false
    command -v rkhunter   &>/dev/null && tem_rkh=true
    command -v chkrootkit &>/dev/null && tem_chk=true

    if ! $tem_rkh && ! $tem_chk; then
        warn "Nem rkhunter nem chkrootkit estão instalados. Pulando esta etapa."
        return 0
    fi

    if $tem_rkh; then
        # ── PKGMGR=RPM: o rkhunter valida arquivos pelo rpm, o que reduz falsos
        # positivos depois de cada atualização do Tumbleweed. Vai em .conf.local,
        # que não é sobrescrito por updates do pacote.
        local conf_local="/etc/rkhunter.conf.local"
        if [[ ! -f "$conf_local" ]] || ! grep -q '^PKGMGR=' "$conf_local"; then
            echo "PKGMGR=RPM" >> "$conf_local"
            log "PKGMGR=RPM definido em ${conf_local}"
        fi

        # ── Wrapper temporário egrep→grep -E ─────────────────────────────────
        # rkhunter chama egrep internamente (obsoleto); o wrapper evita avisos.
        passo "Criando wrapper temporário egrep → grep -E..."
        local wrapper_dir
        wrapper_dir="$(mktemp -d)"
        printf '#!/usr/bin/env bash\nexec grep -E "$@" 2>/dev/null\n' > "${wrapper_dir}/egrep"
        chmod +x "${wrapper_dir}/egrep"
        log "Wrapper temporário criado em ${wrapper_dir}/egrep."

        passo "Atualizando base de dados do rkhunter..."
        env PATH="${wrapper_dir}:${PATH}" rkhunter --update \
            || warn "Atualização do rkhunter retornou avisos (verifique manualmente)."
        env PATH="${wrapper_dir}:${PATH}" rkhunter --propupd
        log "Propriedades do sistema registradas no rkhunter."

        rm -rf "${wrapper_dir}"
        log "Wrapper temporário removido."

        # ── Wrapper permanente para uso no cron ──────────────────────────────
        local wrapper_cron="/usr/local/bin/egrep"
        if [[ ! -f "$wrapper_cron" ]]; then
            passo "Criando wrapper permanente egrep → grep -E em ${wrapper_cron}..."
            printf '#!/usr/bin/env bash\nexec grep -E "$@" 2>/dev/null\n' > "$wrapper_cron"
            chmod +x "$wrapper_cron"
            log "Wrapper permanente criado: ${wrapper_cron}"
        else
            log "Wrapper permanente já existe: ${wrapper_cron}"
        fi
    fi

    # ── Cron: scan diário às 03:00 ───────────────────────────────────────────
    # O original encadeava com '&&': como o rkhunter sai com código ≠ 0 quando
    # ENCONTRA avisos, o chkrootkit deixava de rodar justamente nesses casos.
    # Aqui os dois rodam sempre, em sequência.
    local CRON_FILE="/etc/cron.d/rootkit-scan-diario"
    passo "Agendando scan de rootkits em ${CRON_FILE}..."

    {
        echo "# Rootkit scan diário às 03:00"
        echo "# Gerado por security-suite-opensuse.sh"
        echo "SHELL=/bin/sh"
        echo "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin"
        echo ""
        if $tem_rkh; then
            echo "0 3 * * *  root  rkhunter --check --skip-keypress --report-warnings-only >> /var/log/rkhunter_diario.log 2>&1"
        fi
        if $tem_chk; then
            echo "10 3 * * *  root  chkrootkit >> /var/log/chkrootkit_diario.log 2>&1"
        fi
    } > "$CRON_FILE"
    chmod 644 "$CRON_FILE"

    $tem_rkh && log "  - RKHunter   às 03:00 → /var/log/rkhunter_diario.log"
    $tem_chk && log "  - CHKRootkit às 03:10 → /var/log/chkrootkit_diario.log"
    warn "Depois de 'zypper dup', rode 'sudo rkhunter --propupd' se aparecerem alertas de arquivos alterados."
}

# ==============================================================================
# OpenVPN - VPN
# No openSUSE o serviço é por perfil: openvpn@<nome>.service lê /etc/openvpn/<nome>.conf
# (não existe um "openvpn.service" genérico como no Debian).
# ==============================================================================

configurar_openvpn() {
    titulo "Configurando OpenVPN"

    if ! systemctl list-unit-files 'openvpn@.service' --no-legend 2>/dev/null | grep -q '^openvpn@.service'; then
        warn "Template openvpn@.service não encontrado. Verifique a instalação do openvpn."
        return 0
    fi

    local conf nome achou=false
    shopt -s nullglob
    for conf in /etc/openvpn/*.conf; do
        nome="$(basename "$conf" .conf)"
        achou=true
        passo "Perfil '${nome}' encontrado — habilitando openvpn@${nome}..."
        systemctl enable "openvpn@${nome}"
        systemctl start  "openvpn@${nome}" || warn "Não foi possível iniciar openvpn@${nome}."
        log "openvpn@${nome} habilitado no boot."
    done
    shopt -u nullglob

    if ! $achou; then
        warn "Nenhum perfil .conf encontrado em /etc/openvpn/."
        if compgen -G "/etc/openvpn/*.ovpn" > /dev/null; then
            warn "Há arquivos .ovpn: o serviço só lê .conf. Copie com a extensão trocada:"
            warn "  sudo cp /etc/openvpn/NOME.ovpn /etc/openvpn/NOME.conf"
        fi
        warn "Depois: sudo systemctl enable --now openvpn@<nome-do-perfil>"
        warn "No desktop, é mais simples importar o .ovpn pelo NetworkManager (plugin instalado acima)."
    fi
}

# ==============================================================================
# ClamTk (GUI do ClamAV) via Flatpak
# O Flatpak traz o próprio ClamAV e base de dados, separados do clamd do sistema,
# e só enxerga as pastas liberadas no Flatseal. Instalado em escopo --system
# porque o script roda como root.
# ==============================================================================

instalar_clamtk_flatpak() {
    titulo "Instalando ClamTk (Flatpak)"

    if ! command -v flatpak &>/dev/null; then
        warn "flatpak não instalado. Pulando o ClamTk."
        return 0
    fi

    local app_id="com.gitlab.davem.ClamTk"

    flatpak remote-add --system --if-not-exists flathub "$FLATHUB_URL"

    if ! flatpak remote-info --system flathub "$app_id" &>/dev/null; then
        warn "ClamTk (${app_id}) não encontrado no Flathub. Pulando."
        return 0
    fi

    if flatpak install --system -y --noninteractive flathub "$app_id"; then
        log "ClamTk instalado via Flatpak."
    else
        warn "Falha ao instalar o ClamTk via Flatpak."
    fi
}

# ==============================================================================
# RESUMO FINAL
# ==============================================================================

resumo() {
    titulo "Configuração Concluída — ${DISTRO_NOME}"
    echo ""
    echo -e "${GREEN}  ✔ Pacotes instalados"
    echo "  ✔ UFW ativo (firewalld desativado e mascarado)"
    echo "  ✔ Daemon de cron ativo"
    echo "  ✔ ClamAV com scan diário às 02:00"
    command -v rkhunter   &>/dev/null && echo "  ✔ RKHunter com scan diário às 03:00"
    command -v chkrootkit &>/dev/null && echo "  ✔ CHKRootkit com scan diário às 03:10"
    echo -e "  ✔ OpenVPN configurado por perfil (openvpn@<nome>)${NC}"
    echo ""
    echo "Logs de segurança (execuções futuras):"
    echo "  /var/log/clamav/scan_diario.log"
    echo "  /var/log/rkhunter_diario.log"
    echo "  /var/log/chkrootkit_diario.log"
    echo ""
    echo "Log desta instalação:"
    echo "  ${LOG_FILE}"
    echo ""
    echo "Fim: $(date '+%Y-%m-%d %H:%M:%S')"
    echo "============================================================"
}

# ==============================================================================
# EXECUÇÃO PRINCIPAL
# ==============================================================================

main() {
    if [[ $EUID -ne 0 ]]; then
        echo "[ERRO] Este script precisa ser executado como root (use: sudo $0)" >&2
        exit 1
    fi

    iniciar_log
    cabecalho_log

    detectar_sistema
    instalar
    configurar_ufw
    configurar_cron_daemon
    configurar_clamav
    configurar_rootkit_scan
    configurar_openvpn
    instalar_clamtk_flatpak
    resumo
}

# Só executa main quando rodado diretamente (permite `source` para testes)
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    main "$@"
fi
