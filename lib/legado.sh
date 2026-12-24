# shellcheck shell=bash
# Restos dos scripts antigos (pasta legado/). Cada item só sai na etapa que traz o substituto dele.

_ATALHOS_FIREJAIL=(firefox chromium vlc mpv evince zathura transmission-gtk transmission-qt libreoffice)

_existe() { [[ -e "${SHT_RAIZ:-}$1" || -L "${SHT_RAIZ:-}$1" ]]; }

# Uma linha por item encontrado: ETAPA|CAMINHO|O QUE É
legado_listar() {
    local raiz="${SHT_RAIZ:-}" nome etapa caminho texto plugins=/usr/lib/zypp/plugins/commit

    if iguais "$raiz/usr/local/bin/egrep" <(printf '#!/usr/bin/env bash\nexec grep -E "$@" 2>/dev/null\n'); then
        echo "1|/usr/local/bin/egrep|substitui um comando do sistema e esconde erros"
    fi
    for nome in "${_ATALHOS_FIREJAIL[@]}"; do
        if [[ "$(readlink "$raiz/usr/local/bin/$nome")" == /usr/bin/firejail ]]; then
            echo "1|/usr/local/bin/$nome|força o $nome dentro do Firejail"
        fi
    done
    if _existe "$plugins/secops-hooks" && compgen -G "$raiz$plugins/*etckeeper*" >/dev/null; then
        echo "1|$plugins/secops-hooks|repete o que o etckeeper já faz"
    fi

    while IFS='|' read -r etapa caminho texto; do
        if _existe "$caminho"; then echo "$etapa|$caminho|$texto"; fi
    done <<'FIM'
2|/etc/cron.d/secops-audit|verificação de portas antiga
2|/etc/systemd/system/secops-monitor.service|avisos antigos
2|/usr/local/lib/secops|programa dos avisos antigos
2|/usr/local/sbin/secops-audit|verificação de portas antiga
3|/etc/cron.d/clamav-scan-diario|scan antigo do antivírus
3|/etc/cron.d/rootkit-scan-diario|scan antigo de rootkits
3|/etc/systemd/system/secops-rkhunter.timer|scan antigo de rootkits
4|/usr/local/bin/vpn-br-select|VPN antiga
FIM
}

# Remove só os itens desta etapa, guardando uma cópia de cada um.
legado_substituir() {
    local etapa caminho _
    while IFS='|' read -r etapa caminho _; do
        [[ "$etapa" == 1 ]] || continue
        copia_de_seguranca "$caminho" >/dev/null
        remover_arquivo "$caminho"
        feito "Removido: $caminho"
    done < <(legado_listar)
}
