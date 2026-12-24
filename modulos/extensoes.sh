# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="Se houver Firefox, Chrome ou Chromium: uBlock, Privacy Badger, Bitwarden e Consent-O-Matic"
MODULO_PADRAO=ligado

instalar_modulo() {
    aplicar_extensoes || pular "não achei Firefox, Chrome nem Chromium instalados pela distro"
    feito "As extensões entram na próxima vez que o navegador abrir. Você pode desativar as que não quiser."
}
