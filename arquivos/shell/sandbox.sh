# shellcheck shell=sh
# Atalhos do security-hardening-toolkit, para bash e zsh.
alias jail='sandbox-run'            # programa suspeito: sem rede e com pasta pessoal vazia
alias jail-net='sandbox-run --net'  # igual, mas com rede
alias jail-shell='sandbox-run bash' # terminal descartável
