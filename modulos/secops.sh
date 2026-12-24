# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="Painel secops: portas abertas, qual programa usa cada uma, e avisos na tela"
MODULO_PADRAO=ligado

_TEXTUAL=8.2.8    # usado só onde a distro tem uma versão antiga

_textual_serve() {
    "$1" -I -c 'import sys
from importlib.metadata import version
import textual
sys.exit(tuple(int(n) for n in version("textual").split(".")[:2]) < (2, 1))' &>/dev/null
}

_instalar_textual() {
    local venv="$_PASTA_SECOPS/venv"
    instalar_pacotes --opcional textual
    if simulando || _textual_serve /usr/bin/python3; then return 0; fi
    if [[ -x "$venv/bin/python" ]] && _textual_serve "$venv/bin/python"; then return 0; fi
    aviso "O Textual desta distro é antigo. Instalando a versão $_TEXTUAL numa pasta isolada, $venv."
    instalar_pacotes --opcional python-venv
    if ! { python3 -m venv --clear "$venv" && "$venv/bin/pip" install --quiet --disable-pip-version-check "textual==$_TEXTUAL"; }; then
        rm -rf "$venv"
        falhar "Não consegui instalar o Textual, usado pela tela."
    fi
}

_guardar_journal() {
    gravar_arquivo /etc/systemd/journald.conf.d/10-secops.conf <"$_RAIZ_PROJETO/arquivos/journald/10-secops.conf"
    if [[ "$ARQUIVO_MUDOU" == 1 ]]; then servico restart systemd-journald.service; fi
}

instalar_modulo() {
    local unidade mudou
    instalar_codigo_secops
    mudou=$SECOPS_MUDOU
    _instalar_textual
    if tem_janelas; then instalar_pacotes --opcional notificacoes; fi
    _guardar_journal
    for unidade in secops-coletor.service secops-avisos.service; do
        gravar_unidade "$unidade"
        mudou=$((mudou | ARQUIVO_MUDOU))
    done
    servico daemon-reload
    servico enable --now secops-coletor.service secops-avisos.service
    if ((mudou)); then servico restart secops-coletor.service secops-avisos.service; fi
    simulando || pendencia "Rode 'secops' no terminal e revise as portas abertas."
    feito "Para abrir o painel: secops"
}
