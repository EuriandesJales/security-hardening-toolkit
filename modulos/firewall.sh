# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="Firewall UFW: bloqueia o que vem de fora e libera o que sai"
MODULO_PADRAO=ligado

# Regra de liberação que a pessoa já criou para esta porta, se houver.
_regra_existente() {
    local porta="$1" nome='-'
    [[ "$porta" == 22 ]] && nome='ssh|SSH|OpenSSH'
    LC_ALL=C ufw show added 2>/dev/null \
        | grep -E '^ufw (route )?(allow|limit) ' \
        | grep -E "( port | |,)($porta|$nome)(/tcp|,| |\$)" | head -1
}

_liberar_ssh() {
    local porta="$1" regra ip porta_atual
    regra=$(_regra_existente "$porta") || true
    if [[ -z "$regra" ]]; then
        executar ufw limit "$porta/tcp" comment 'SSH'
        feito "SSH liberado na porta $porta, com limite de tentativas."
        return 0
    fi
    log "A porta $porta do SSH já tem uma regra sua; mantida como está."
    # Regra só para alguns endereços: garante que a conexão atual não caia.
    read -r ip _ _ porta_atual <<<"${SHT_SSH_CONNECTION:-}" || true
    if [[ "$regra" == *" from "* && "${porta_atual:-}" == "$porta" ]]; then
        executar ufw limit from "$ip" to any port "$porta" proto tcp comment 'SSH desta instalação'
    fi
}

# Sem isto, o UFW pode ligar pela metade depois de reiniciar. Com o iptables antigo, ele tropeça
# na trava do próprio comando anterior enquanto os módulos do kernel ainda carregam.
_garantir_no_boot() {
    local modulo lista=''
    if iptables --version 2>/dev/null | grep legacy >/dev/null; then
        for modulo in ip_tables iptable_filter ip6_tables ip6table_filter; do
            if modinfo "$modulo" &>/dev/null; then lista+="$modulo"$'\n'; fi
        done
    fi
    if [[ -n "$lista" ]]; then
        gravar_arquivo /etc/modules-load.d/secops-ufw.conf <<<"# Gerado pelo security-hardening-toolkit"$'\n'"${lista%$'\n'}"
    fi
    gravar_arquivo /usr/local/sbin/secops-firewall 0755 <"$_RAIZ_PROJETO/arquivos/bin/secops-firewall"
    gravar_arquivo /etc/systemd/system/secops-firewall.service <"$_RAIZ_PROJETO/arquivos/systemd/secops-firewall.service"
    executar systemctl daemon-reload
    executar systemctl enable secops-firewall.service
}

_devolver_firewalld() {
    aviso "O UFW não ligou. Voltando ao firewalld."
    executar systemctl unmask firewalld || true
    executar systemctl enable --now firewalld || true
}

instalar_modulo() {
    local portas='' porta tinha_firewalld=0 ufw_novo=0

    # No Arch, atualizar o kernel apaga os módulos do que está em uso, e o firewall não liga.
    if [[ -d "${SHT_RAIZ:-}/usr/lib/modules" && ! -d "${SHT_RAIZ:-}/usr/lib/modules/$(uname -r)" ]]; then
        simulando || falhar "O kernel foi atualizado e o antigo ainda está em uso. Reinicie o computador e rode de novo."
        aviso "O kernel foi atualizado: reinicie o computador antes de instalar."
    fi

    # Antes de qualquer mudança: por onde a pessoa entra neste computador?
    if ssh_ativo; then
        if simulando && [[ $EUID -ne 0 ]]; then
            echo "[simulação] a porta do SSH será descoberta na instalação e liberada antes de ligar o firewall"
        else
            portas=$(portas_ssh) || falhar "O SSH está ativo, mas não descobri em qual porta. Não mexi no firewall."
        fi
    fi

    familia_instalado ufw || ufw_novo=1
    instalar_pacotes ufw
    # O pacote do Fedora já vem com a porta 22 aberta e sem limite.
    if ((ufw_novo)) && LC_ALL=C ufw show added 2>/dev/null | grep -x 'ufw allow SSH' >/dev/null; then
        executar ufw delete allow SSH
    fi
    if tem_janelas; then instalar_pacotes --opcional gufw; fi

    executar ufw default deny incoming
    if LC_ALL=C ufw status 2>/dev/null | grep '^Status: active' >/dev/null; then
        log "O UFW já estava ligado: suas regras de saída e encaminhamento ficam como estão."
    else
        executar ufw default allow outgoing
        executar ufw default deny routed
        executar ufw logging low
    fi

    for porta in $portas; do _liberar_ssh "$porta"; done
    [[ -n "$portas" ]] || feito "Nenhuma porta de entrada foi aberta."

    if ip link show virbr0 &>/dev/null; then
        # Máquinas virtuais (libvirt): só DHCP e DNS, presos à rede virtual.
        executar ufw allow in on virbr0 to any port 67 proto udp comment 'libvirt DHCP'
        executar ufw allow in on virbr0 to any port 53 proto udp comment 'libvirt DNS'
        executar ufw allow in on virbr0 to any port 53 proto tcp comment 'libvirt DNS'
        executar ufw route allow in on virbr0 comment 'libvirt para fora'
    fi

    # Dois firewalls brigam entre si.
    if _unidade_em_uso firewalld.service; then
        aviso "Este sistema usa o firewalld. Ele será desligado para o UFW assumir."
        tinha_firewalld=1
        trap '[[ $? -eq 0 ]] || _devolver_firewalld' EXIT
        executar systemctl disable --now firewalld
        executar systemctl mask firewalld
    elif [[ "$FAMILIA" == fedora || "$FAMILIA" == opensuse ]]; then
        # Outro pacote pode trazer o firewalld depois, já habilitado.
        executar systemctl mask firewalld
    fi
    executar ufw --force enable
    executar systemctl enable --now ufw
    ((tinha_firewalld)) && trap - EXIT
    _garantir_no_boot

    if _unidade_em_uso nftables.service; then
        aviso "O serviço nftables está habilitado e pode apagar as regras do UFW ao iniciar. Se você não o usa: sudo systemctl disable nftables"
    fi
    if command -v docker &>/dev/null; then
        aviso "Portas publicadas pelo Docker passam por fora do UFW. Prefira publicar em 127.0.0.1."
    fi
    feito "Firewall configurado."
}
