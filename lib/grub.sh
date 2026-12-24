# shellcheck shell=bash
# Mudança segura na linha de comando do kernel, pelo GRUB.

grub_presente() {
    [[ -f "${SHT_RAIZ:-}/etc/default/grub" && -f "${SHT_RAIZ:-}/boot/grub/grub.cfg" ]] \
        && command -v grub-mkconfig &>/dev/null
}

# grub_incluir_parametro ARQ PARAM: acrescenta em GRUB_CMDLINE_LINUX_DEFAULT.
# Não faz nada se a linha já tiver um parâmetro com o mesmo nome (o texto antes do "=").
grub_incluir_parametro() {
    local arquivo="$1" param="$2" var=GRUB_CMDLINE_LINUX_DEFAULT
    local origem="${SHT_RAIZ:-}$1" numero linha valor aspas resto novo
    local re_aspas="^$var=([\"'])(.*)\\1([[:space:]]*(#.*)?)\$"
    local re_simples="^$var=([^[:space:]\"']*)([[:space:]]*(#.*)?)\$"

    if grep -qE "^GRUB_CMDLINE_LINUX(_DEFAULT)?=.*[\"' ]${param%%=*}=" "$origem"; then return 0; fi
    numero=$(grep -nE "^$var=" "$origem" | tail -1 | cut -d: -f1) || true
    if [[ -z "$numero" ]]; then
        gravar_arquivo "$arquivo" < <(cat "$origem"; printf '%s="%s"\n' "$var" "$param")
        return
    fi
    linha=$(sed -n "${numero}p" "$origem")
    if [[ "$linha" =~ $re_aspas ]]; then
        aspas="${BASH_REMATCH[1]}" valor="${BASH_REMATCH[2]}" resto="${BASH_REMATCH[3]}"
    elif [[ "$linha" =~ $re_simples ]]; then
        aspas='"' valor="${BASH_REMATCH[1]}" resto="${BASH_REMATCH[2]}"
    else
        erro "Não entendi a linha $var em $arquivo."
        return 1
    fi
    novo="$var=$aspas${valor:+$valor }$param$aspas$resto"
    gravar_arquivo "$arquivo" < <(LINHA="$novo" awk -v n="$numero" 'NR == n { print ENVIRON["LINHA"]; next } { print }' "$origem")
}

# Gera o grub.cfg ao lado do atual e só troca se ele for válido e tiver PARAM.
grub_aplicar() {
    local param="$1" atual="${SHT_RAIZ:-}/boot/grub/grub.cfg" novo
    if simulando; then echo "[simulação] gerar e conferir /boot/grub/grub.cfg"; return 0; fi
    novo="$atual.sht"
    if grub-mkconfig -o "$novo" &>/dev/null \
        && grub-script-check "$novo" \
        && grep -E '^[[:space:]]*linux' "$novo" 2>/dev/null | grep -F -- "$param" >/dev/null \
        && mv -f "$novo" "$atual"; then
        return 0
    fi
    rm -f "$novo"
    return 1
}
