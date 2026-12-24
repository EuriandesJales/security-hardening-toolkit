# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="DNS criptografado, que também bloqueia sites maliciosos (Quad9)"
MODULO_PADRAO=ligado

_STUB=/run/systemd/resolve/stub-resolv.conf
_CONF_RESOLVED=/etc/systemd/resolved.conf.d/10-secops-dns.conf
_CONF_NM=/etc/NetworkManager/conf.d/20-secops-dns.conf
_CONF_NETCONFIG=/etc/sysconfig/network/config

_nomes_resolvem() {
    local tentativa nome
    for tentativa in 1 2 3 4 5; do
        ((tentativa == 1)) || sleep 2
        for nome in quad9.net kernel.org; do
            getent ahosts "$nome" &>/dev/null && return 0
        done
    done
    return 1
}

# Imprime por que a pessoa já cuida do próprio DNS; devolve 1 se não cuida.
_dns_proprio() {
    local raiz="${SHT_RAIZ:-}" arquivo uuid tipo
    for arquivo in "$raiz"/etc/systemd/resolved.conf "$raiz"/etc/systemd/resolved.conf.d/*.conf; do
        [[ "$arquivo" == "$raiz$_CONF_RESOLVED" ]] && continue
        if grep -qsE '^[[:space:]]*DNS=[^[:space:]]' "$arquivo"; then
            echo "você já escolheu um DNS em ${arquivo#"$raiz"}"
            return 0
        fi
    done
    if grep -sE '^nameserver[[:space:]]+(127\.|::1)' "$raiz/etc/resolv.conf" | grep -vE '127\.0\.0\.5[34]$' >/dev/null; then
        echo "este computador já usa um servidor de DNS próprio"
        return 0
    fi
    # Escolhido na tela de rede. O DNS que vem com uma VPN não conta: ele só vale para ela.
    while IFS=: read -r uuid tipo; do
        case "$tipo" in ''|vpn|wireguard|tun|loopback|bridge) continue ;; esac
        if nmcli -g ipv4.dns,ipv6.dns connection show "$uuid" 2>/dev/null | grep '[0-9a-f]' >/dev/null; then
            echo "você já escolheu um DNS nas configurações de rede. Para usar o Quad9, apague-o lá e rode: ./install.sh --so dns"
            return 0
        fi
    done < <(nmcli -t -f UUID,TYPE connection show --active 2>/dev/null)
    return 1
}

_recarregar_rede() {
    if systemctl is-active --quiet NetworkManager.service; then
        executar nmcli general reload || true
    fi
}

# Chamada na saída do módulo: se não terminou bem, tudo volta como era.
_restaurar_dns() {
    local rc=$? arquivo
    ((_concluido)) && return 0
    trap '' INT
    aviso "Voltando o DNS ao que era."
    for arquivo in "${!_copias[@]}"; do
        restaurar_copia "${_copias[$arquivo]}" "$arquivo" 2>/dev/null || true
    done
    if ((_resolved_ativo)); then
        systemctl restart systemd-resolved.service || true
    else
        systemctl disable --now systemd-resolved.service || true
    fi
    _recarregar_rede
    exit "$rc"
}

instalar_modulo() {
    local motivo arquivo mudou=0

    em_conteiner && pular "o DNS de um contêiner é controlado por fora dele"
    if motivo=$(_dns_proprio); then pular "$motivo"; fi
    if ! simulando && ! _nomes_resolvem; then
        pular "sem internet agora; rode de novo quando estiver conectado"
    fi

    # O pacote do systemd-resolved já mexe no resolv.conf ao ser instalado,
    # então as cópias vêm antes dele.
    declare -gA _copias=()
    _concluido=0 _resolved_ativo=0
    if systemctl is-active --quiet systemd-resolved.service; then _resolved_ativo=1; fi
    if ! simulando; then
        for arquivo in /etc/resolv.conf "$_CONF_RESOLVED" "$_CONF_NM" "$_CONF_NETCONFIG"; do
            _copias[$arquivo]=$(copia_de_seguranca "$arquivo")
        done
        trap _restaurar_dns EXIT
    fi

    instalar_pacotes resolved
    gravar_arquivo "$_CONF_RESOLVED" <"$_RAIZ_PROJETO/arquivos/dns/10-secops-dns.conf"
    mudou=$((mudou | ARQUIVO_MUDOU))
    gravar_arquivo "$_CONF_NM" <"$_RAIZ_PROJETO/arquivos/dns/20-secops-dns.conf"
    mudou=$((mudou | ARQUIVO_MUDOU))
    # No openSUSE, o netconfig reescreve o resolv.conf.
    if grep -qsE '^NETCONFIG_DNS_POLICY="[^"]' "${SHT_RAIZ:-}$_CONF_NETCONFIG"; then
        gravar_arquivo "$_CONF_NETCONFIG" \
            < <(sed -E 's/^NETCONFIG_DNS_POLICY=.*/NETCONFIG_DNS_POLICY=""/' "${SHT_RAIZ:-}$_CONF_NETCONFIG")
        mudou=1
    fi
    if [[ "$(readlink "${SHT_RAIZ:-}/etc/resolv.conf")" != *"${_STUB#/}" ]]; then mudou=1; fi

    if ((mudou)) || ! ((_resolved_ativo)); then
        executar systemctl enable systemd-resolved.service
        executar systemctl restart systemd-resolved.service
        executar ln -sfn "$_STUB" "${SHT_RAIZ:-}/etc/resolv.conf" \
            || falhar "Não consegui alterar /etc/resolv.conf. Se ele estiver protegido: sudo chattr -i /etc/resolv.conf"
        _recarregar_rede
        simulando || _nomes_resolvem || falhar "Com o DNS novo os sites não abriram."
    fi

    _concluido=1
    feito "DNS do Quad9 em uso, criptografado sempre que a rede permitir."
}
