# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="Firejail e Flatseal: rodar programas suspeitos isolados e controlar permissões"
MODULO_PADRAO=ligado

# Em algumas distros (openSUSE) só um grupo pode usar o Firejail. Sem isto, ele falha.
_dar_acesso_ao_firejail() {
    local binario modo grupo lista=/etc/firejail/firejail.users
    binario=$(command -v firejail) || { simulando && return 0; falhar "O Firejail não foi instalado."; }
    read -r modo grupo < <(stat -c '%a %G' "$binario")
    if (( (8#$modo & 1) == 0 )) && [[ "$grupo" != root ]] \
        && [[ " $(id -nG "$USUARIO_ALVO") " != *" $grupo "* ]]; then
        executar usermod -aG "$grupo" "$USUARIO_ALVO"
        simulando || pendencia "Saia da sessão e entre de novo, para poder usar o Firejail."
    fi
    # Se a lista não existe, todos podem usar; criá-la bloquearia os outros usuários.
    if [[ -f "${SHT_RAIZ:-}$lista" ]] && ! grep -qxF "$USUARIO_ALVO" "${SHT_RAIZ:-}$lista"; then
        # O awk garante a quebra de linha no fim, que pode faltar no original.
        gravar_arquivo "$lista" < <(awk 1 "${SHT_RAIZ:-}$lista"; echo "$USUARIO_ALVO")
    fi
}

# Grava como a própria pessoa: root escrevendo na pasta pessoal pode seguir links indevidos.
_instalar_atalhos() {
    local atalhos="$USUARIO_HOME/.config/secops/sandbox.sh" rc origem
    origem="$_RAIZ_PROJETO/arquivos/shell/sandbox.sh"
    if simulando; then echo "[simulação] atalhos jail, jail-net e jail-shell em $USUARIO_HOME"; return 0; fi
    como_usuario mkdir -p "$(dirname "$atalhos")"
    iguais "$origem" "$atalhos" || como_usuario tee "$atalhos" <"$origem" >/dev/null
    for rc in "$USUARIO_HOME/.bashrc" "$USUARIO_HOME/.zshrc"; do
        [[ -f "$rc" ]] || continue
        grep -qF '# >>> secops-sandbox >>>' "$rc" && continue
        como_usuario tee -a "$rc" >/dev/null <<'FIM'

# >>> secops-sandbox >>>
[ -r "$HOME/.config/secops/sandbox.sh" ] && . "$HOME/.config/secops/sandbox.sh"
# <<< secops-sandbox <<<
FIM
    done
}

_instalar_flatseal() {
    local app=com.github.tchx84.Flatseal
    if em_conteiner; then return 0; fi
    if ! simulando; then
        command -v flatpak &>/dev/null || { aviso "Sem o Flatpak, o Flatseal não foi instalado."; return 0; }
        if flatpak info "$app" &>/dev/null || runuser -u "$USUARIO_ALVO" -- flatpak info --user "$app" &>/dev/null; then
            log "Flatseal já instalado"
            return 0
        fi
    fi
    if ! { executar flatpak remote-add --system --if-not-exists flathub https://dl.flathub.org/repo/flathub.flatpakrepo \
        && executar flatpak install --system --noninteractive -y flathub "$app"; }; then
        aviso "Não consegui instalar o Flatseal; sigo sem ele."
    fi
}

instalar_modulo() {
    instalar_pacotes firejail
    instalar_pacotes --opcional firejail-perfis
    if tem_janelas; then instalar_pacotes --opcional flatpak; fi
    _dar_acesso_ao_firejail
    gravar_arquivo /etc/firejail/secops-untrusted.profile <"$_RAIZ_PROJETO/arquivos/firejail/secops-untrusted.profile"
    gravar_arquivo /usr/local/bin/sandbox-run 0755 <"$_RAIZ_PROJETO/arquivos/bin/sandbox-run"
    _instalar_atalhos
    if tem_janelas; then _instalar_flatseal; fi
    feito "Para abrir um programa isolado: jail PROGRAMA"
}
