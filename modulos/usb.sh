# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="Procura vírus no pendrive ao conectar e avisa o resultado"
MODULO_PADRAO=ligado

instalar_modulo() {
    instalar_codigo_secops
    gravar_arquivo /etc/secops/usb <<<"Com este arquivo, o secops verifica pendrives ao conectar. Para parar: apague-o e reinicie."
    if [[ "$ARQUIVO_MUDOU" == 1 ]] && systemctl is-active --quiet secops-avisos.service; then
        servico restart secops-avisos.service
    fi
    if ! simulando && ! em_conteiner && ! systemctl is-active --quiet secops-avisos.service; then
        aviso "A verificação de pendrives depende do módulo secops, que não está funcionando."
    fi
    if ! simulando && ! command -v clamscan &>/dev/null; then
        aviso "Sem o módulo antivirus, os pendrives não serão verificados."
    fi
}
