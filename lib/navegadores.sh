# shellcheck shell=bash
# Extensões de segurança por política: entram sozinhas, e a pessoa pode desativar.

_LOJA=https://clients2.google.com/service/update2/crx
_BITWARDEN=nngceckbapebfimnlniiiahkandclblb
_UBLOCK_LITE=ddkjiahejlhfcafbddmgiahcphecmpfh
_PRIVACY_BADGER=pkehgijcmpdhfbdbbnkijodmdjhbjlgp
_CONSENT=mdjildafknihdffpkfmmpnpoiajfjnjd
_TRAFFICLIGHT=cfnpidifppmenkapgihekkeednfoenal
_MARCA_TRAFFICLIGHT=/etc/secops/trafficlight

_politica_chromium() {
    local id separador=''
    printf '{\n  "ExtensionSettings": {'
    for id in "$@"; do
        printf '%s\n    "%s": {"installation_mode": "normal_installed", "update_url": "%s"}' "$separador" "$id" "$_LOJA"
        separador=,
    done
    printf '\n  }\n}\n'
}

# extensoes_chromium PASTA ID...: não toca em política de outra origem.
extensoes_chromium() {
    local pasta="$1" nosso=10-secops.json outro; shift
    for outro in "${SHT_RAIZ:-}$pasta"/*.json; do
        [[ -f "$outro" && "$(basename "$outro")" != "$nosso" ]] || continue
        if grep -qE '"Extension(Settings|InstallForcelist)"' "$outro"; then
            aviso "Já existe uma política de extensões em $pasta; mantida como está."
            return 0
        fi
    done
    if [[ -e "${SHT_RAIZ:-}$_MARCA_TRAFFICLIGHT" ]]; then set -- "$@" "$_TRAFFICLIGHT"; fi
    gravar_arquivo "$pasta/$nosso" < <(_politica_chromium "$@")
}

# O Firefox lê um arquivo só. Se ele não for o que gravamos, é de outra pessoa.
extensoes_firefox() {
    local arquivo=/etc/firefox/policies/policies.json raiz="${SHT_RAIZ:-}" registro=/var/lib/secops/firefox-politica.soma
    if [[ -e "$raiz$arquivo" && "$(sha256sum <"$raiz$arquivo")" != "$(cat "$raiz$registro" 2>/dev/null)" ]]; then
        aviso "O Firefox já tem uma política sua em $arquivo; mantida como está."
        return 0
    fi
    gravar_arquivo "$arquivo" <"$_RAIZ_PROJETO/arquivos/navegador/firefox.json"
    if ! simulando; then gravar_arquivo "$registro" < <(sha256sum <"$raiz$arquivo"); fi
}

# Aplica em cada navegador instalado, fora o Brave. Devolve 1 se não achar nenhum.
aplicar_extensoes() {
    local achou=1
    if command -v google-chrome-stable &>/dev/null || command -v google-chrome &>/dev/null; then
        extensoes_chromium /etc/opt/chrome/policies/managed "$_BITWARDEN" "$_UBLOCK_LITE" "$_PRIVACY_BADGER" "$_CONSENT"
        achou=0
    fi
    if command -v chromium &>/dev/null || command -v chromium-browser &>/dev/null; then
        extensoes_chromium /etc/chromium/policies/managed "$_BITWARDEN" "$_UBLOCK_LITE" "$_PRIVACY_BADGER" "$_CONSENT"
        achou=0
    fi
    if command -v firefox &>/dev/null || command -v firefox-esr &>/dev/null; then
        extensoes_firefox
        achou=0
    fi
    return "$achou"
}

# O Brave já bloqueia anúncios, rastreadores e avisos de cookies: só falta o gerenciador de senhas.
extensoes_brave() { extensoes_chromium /etc/brave/policies/managed "$_BITWARDEN"; }

tem_brave() { command -v brave-browser &>/dev/null || command -v brave &>/dev/null || command -v brave-browser-stable &>/dev/null; }
