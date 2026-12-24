# shellcheck shell=bash
# Restos dos scripts antigos (pasta legado/). Cada item só sai depois que o módulo que o
# substitui terminou bem, para a pessoa nunca ficar sem a proteção.

_ATALHOS_FIREJAIL=(firefox chromium vlc mpv evince zathura transmission-gtk transmission-qt libreoffice)
_MARCA_ATALHOS='secops-aliases'

_existe() { [[ -e "${SHT_RAIZ:-}$1" || -L "${SHT_RAIZ:-}$1" ]]; }

# Uma linha por item encontrado: MÓDULO|CAMINHO|O QUE É. "sempre" não depende de módulo.
legado_listar() {
    local raiz="${SHT_RAIZ:-}" nome modulo caminho texto plugins=/usr/lib/zypp/plugins/commit

    if iguais "$raiz/usr/local/bin/egrep" <(printf '#!/usr/bin/env bash\nexec grep -E "$@" 2>/dev/null\n'); then
        echo "sempre|/usr/local/bin/egrep|substitui um comando do sistema e esconde erros"
    fi
    for nome in "${_ATALHOS_FIREJAIL[@]}"; do
        if [[ "$(readlink "$raiz/usr/local/bin/$nome")" == /usr/bin/firejail ]]; then
            echo "sempre|/usr/local/bin/$nome|força o $nome dentro do Firejail"
        fi
    done
    if _existe "$plugins/secops-hooks" && compgen -G "$raiz$plugins/*etckeeper*" >/dev/null; then
        echo "sempre|$plugins/secops-hooks|repete o que o etckeeper já faz"
    fi
    if [[ -n "${USUARIO_HOME:-}" ]]; then
        for caminho in "$USUARIO_HOME/.bashrc" "$USUARIO_HOME/.zshrc"; do
            if grep -qsF "# >>> $_MARCA_ATALHOS >>>" "$caminho"; then
                echo "secops|$caminho|só o trecho de atalhos antigos"
            fi
        done
    fi

    while IFS='|' read -r modulo caminho texto; do
        if _existe "$caminho"; then echo "$modulo|$caminho|$texto"; fi
    done <<'FIM'
secops|/etc/cron.d/secops-audit|verificação de portas antiga
secops|/etc/systemd/system/secops-monitor.service|avisos antigos
secops|/usr/local/lib/secops|programa dos avisos antigos
secops|/usr/local/sbin/secops-audit|verificação de portas antiga
scans|/etc/cron.d/clamav-scan-diario|scan antigo do antivírus
rootkit|/etc/cron.d/rootkit-scan-diario|scan antigo de rootkits
rootkit|/etc/systemd/system/secops-rkhunter.timer|scan antigo de rootkits
rootkit|/etc/systemd/system/secops-rkhunter.service|scan antigo de rootkits
rootkit|/usr/local/sbin/secops-rkhunter-run|scan antigo de rootkits
vpn|/usr/local/bin/vpn-br-select|VPN antiga
FIM
}

_tirar_atalhos() {
    local rc="$1" novo
    novo=$(mktemp)
    awk -v m="$_MARCA_ATALHOS" '
        $0 == "# >>> " m " >>>" { fora = 1 }
        !fora { print }
        $0 == "# <<< " m " <<<" { fora = 0 }' "$rc" >"$novo"
    # Sem a linha de fechamento, apagaria o resto do arquivo: melhor não mexer.
    if grep -qF "# <<< $_MARCA_ATALHOS <<<" "$rc"; then
        como_usuario tee "$rc" <"$novo" >/dev/null
    fi
    rm -f "$novo"
}

# legado_substituir MÓDULO...: remove os itens desses módulos, guardando uma cópia de cada um.
legado_substituir() {
    local modulo caminho _ mudou=0
    while IFS='|' read -r modulo caminho _; do
        [[ "$modulo" == sempre || " $* " == *" $modulo "* ]] || continue
        if simulando; then
            case "$caminho" in
                */.bashrc|*/.zshrc) echo "[simulação] tirar de $caminho só o trecho de atalhos antigos" ;;
                *) remover_arquivo "$caminho" ;;
            esac
            continue
        fi
        case "$caminho" in
            */.bashrc|*/.zshrc) copia_de_seguranca "${caminho#"${SHT_RAIZ:-}"}" >/dev/null; _tirar_atalhos "$caminho"; feito "Atalhos antigos retirados de $caminho"; continue ;;
            /etc/systemd/system/*) systemctl disable --now "$(basename "$caminho")" &>/dev/null || true; mudou=1 ;;
        esac
        copia_de_seguranca "$caminho" >/dev/null
        if [[ -d "${SHT_RAIZ:-}$caminho" && ! -L "${SHT_RAIZ:-}$caminho" ]]; then
            rm -rf -- "${SHT_RAIZ:-}$caminho"
        else
            remover_arquivo "$caminho"
        fi
        feito "Removido: $caminho"
    done < <(legado_listar)
    if ((mudou)); then systemctl daemon-reload || true; fi
}
