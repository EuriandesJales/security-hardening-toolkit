# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="Firewall UFW: bloqueia o que vem de fora e libera o que sai"
MODULO_PADRAO=ligado

# Como as regras que a pessoa já tem tratam a entrada nesta porta tcp:
# livre, bloqueada, restrita (só alguns endereços ou interfaces) ou nenhuma.
_situacao_da_porta() {
    local porta="$1" nome='-' linha situacao=nenhuma
    [[ "$porta" == 22 ]] && nome='ssh|SSH|OpenSSH'
    while read -r linha; do
        linha="${linha%% comment *}"
        [[ "$linha" =~ ^ufw\ (allow|limit|deny|reject)\ (in\ )?(.*)$ ]] || continue
        local verbo="${BASH_REMATCH[1]}" resto="${BASH_REMATCH[3]}"
        [[ "$resto" != out\ * && "$resto" != *" proto udp"* ]] || continue
        # "22", "22/tcp", "22,80/tcp", "OpenSSH", ou "... port 22 ..."
        grep -qE "(^|port |,)($porta|$nome)(/tcp|,| |\$)" <<<"$resto" || continue
        if [[ "$resto" != *" "* ]] || grep -qE '^(from any )?to any port [^ ]+( proto tcp)?$' <<<"$resto"; then
            case "$verbo" in allow|limit) echo livre ;; *) echo bloqueada ;; esac
            return 0
        fi
        case "$verbo" in allow|limit) situacao=restrita ;; esac
    done < <(LC_ALL=C ufw show added 2>/dev/null)
    echo "$situacao"
}

# Põe a regra antes das outras. O UFW 0.35, do Fedora, não tem "prepend", e "insert" exige uma regra já criada.
_ufw_primeiro() {
    executar ufw prepend "$@" 2>/dev/null || executar ufw insert 1 "$@" 2>/dev/null || executar ufw "$@"
}

_liberar_ssh() {
    local porta="$1" situacao ip porta_atual
    situacao=$(_situacao_da_porta "$porta")
    case "$situacao" in
        nenhuma)
            executar ufw limit "$porta/tcp" comment 'SSH'
            feito "SSH liberado na porta $porta, com limite de tentativas."
            return 0 ;;
        livre)
            log "A porta $porta do SSH já tem uma regra sua; mantida como está."
            return 0 ;;
        bloqueada) aviso "Você bloqueou a porta $porta, do SSH; ela continua bloqueada." ;;
        restrita)  log "A porta $porta do SSH só aceita quem você escolheu; mantida assim." ;;
    esac
    # A conexão desta instalação não pode cair.
    read -r ip _ _ porta_atual <<<"${SHT_SSH_CONNECTION:-}" || true
    if [[ "${porta_atual:-}" == "$porta" ]]; then
        _ufw_primeiro limit from "$ip" to any port "$porta" proto tcp comment 'SSH desta instalação'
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
