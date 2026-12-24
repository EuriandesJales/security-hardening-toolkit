# shellcheck shell=bash
# Quais módulos existem, em que ordem rodam, e como cada um roda isolado.

MODULOS_ORDEM=(firewall ssh kernel dns antivirus secops scans rootkit usb vpn navegador extensoes sandbox gpg wayland trafficlight)

_pasta_modulos() { echo "${SHT_MODULOS_DIR:-$_RAIZ_PROJETO/modulos}"; }

# Um nome por linha: primeiro os da ordem definida, depois os demais.
modulos_disponiveis() {
    local pasta nome arquivo
    pasta=$(_pasta_modulos)
    for nome in "${MODULOS_ORDEM[@]}"; do
        if [[ -f "$pasta/$nome.sh" ]]; then echo "$nome"; fi
    done
    for arquivo in "$pasta"/*.sh; do
        nome=$(basename "$arquivo" .sh)
        [[ " ${MODULOS_ORDEM[*]} " == *" $nome "* ]] || echo "$nome"
    done
}

# modulo_campo NOME MODULO_DESCRICAO|MODULO_PADRAO
modulo_campo() (
    # shellcheck disable=SC2034  # lidos por ${!2}
    MODULO_DESCRICAO='' MODULO_PADRAO=''
    # shellcheck source=/dev/null
    . "$(_pasta_modulos)/$1.sh"
    echo "${!2}"
)

# 0 = feito, 10 = pulado, 130 = interrompido, outro = falhou.
# Processo separado de propósito: em "( set -e; f ) || ..." o Bash ignora o set -e,
# e um módulo continuaria depois de um erro.
rodar_modulo() { bash "$_RAIZ_PROJETO/lib/executor.sh" "$(_pasta_modulos)/$1.sh"; }
