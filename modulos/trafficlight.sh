# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="Opcional: Bitdefender TrafficLight (Web Sage) no Brave, Chrome e Chromium; pede uma conta"
MODULO_PADRAO=desligado

instalar_modulo() {
    gravar_arquivo "$_MARCA_TRAFFICLIGHT" <<<"Pedido na instalação. Apague este arquivo e rode o instalador de novo para retirar."
    if tem_brave; then extensoes_brave; fi
    aplicar_extensoes || tem_brave || pular "não achei nenhum navegador que aceite esta extensão"
}
