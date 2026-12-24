# shellcheck shell=bash
# Histórico de /etc: o estado de antes fica guardado e pode ser consultado ou recuperado.

ETC_MARCA=sht-estado-inicial   # git -C /etc diff sht-estado-inicial

_git_etc() { git -C "${SHT_RAIZ:-}/etc" "$@"; }

etckeeper_iniciar() {
    local etc="${SHT_RAIZ:-}/etc" conf
    titulo "Guardando o estado atual de /etc"
    instalar_pacotes git etckeeper || return 1
    instalar_pacotes --opcional etckeeper-integracao
    if simulando; then
        echo "[simulação] commit do estado atual de /etc com o etckeeper"
        return 0
    fi

    if [[ ! -d "$etc/.git" ]]; then
        conf="$etc/etckeeper/etckeeper.conf"
        if [[ -f "$conf" ]] && ! grep -qx 'VCS="git"' "$conf"; then
            sed -i -E 's/^VCS=/#VCS=/' "$conf"
            printf 'VCS="git"\n' >>"$conf"
        fi
        etckeeper init || return 1
    fi
    chmod 700 "$etc/.git" || return 1

    if [[ -z "$(_git_etc config user.email)" ]]; then
        _git_etc config user.name etckeeper
        _git_etc config user.email etckeeper@localhost
    fi
    if [[ -n "$(_git_etc remote)" ]]; then
        aviso "O histórico de /etc tem um endereço remoto. Ele contém senhas e chaves: não o envie para fora."
    fi

    etckeeper_salvar "Estado inicial, antes do security-hardening-toolkit" || return 1
    _git_etc rev-parse -q --verify "refs/tags/$ETC_MARCA" >/dev/null \
        || _git_etc tag "$ETC_MARCA" || return 1
    log "Estado guardado. Para ver o que mudou depois: sudo git -C /etc diff $ETC_MARCA"
}

# Commit só se algo mudou.
etckeeper_salvar() {
    if simulando; then return 0; fi
    etckeeper unclean || return 0
    etckeeper commit "$1" >/dev/null || { erro "O etckeeper não conseguiu salvar /etc."; return 1; }
}
