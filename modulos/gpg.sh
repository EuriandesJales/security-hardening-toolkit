# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="GnuPG, para assinar e cifrar arquivos (não cria chaves)"
MODULO_PADRAO=ligado

instalar_modulo() { instalar_pacotes gnupg; }
