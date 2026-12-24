# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="Prepara a VPN (WireGuard e OpenVPN); só conecta quando você pedir"
MODULO_PADRAO=ligado

instalar_modulo() {
    instalar_codigo_secops
    instalar_pacotes wireguard-tools
    instalar_pacotes --opcional openvpn ping
    gravar_unidade secops-vpn.service
    servico daemon-reload
    simulando || pendencia "Para usar a VPN, crie uma conta grátis e siga o passo a passo: secops, aba VPN."
}
