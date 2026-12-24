# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="Opcional: preferir Wayland ao X11, que deixa um programa ler o teclado dos outros"
MODULO_PADRAO=desligado

instalar_modulo() {
    local arquivo="$USUARIO_HOME/.config/environment.d/50-secops-wayland.conf" origem
    origem="$_RAIZ_PROJETO/arquivos/wayland/50-secops-wayland.conf"
    compgen -G "${SHT_RAIZ:-}/usr/share/wayland-sessions/*.desktop" >/dev/null || pular "não há sessão Wayland instalada"
    if simulando; then echo "[simulação] gravar $arquivo"; return 0; fi
    como_usuario mkdir -p "$(dirname "$arquivo")"
    como_usuario tee "$arquivo" <"$origem" >/dev/null
    # GNOME: impede que programas X11 capturem o teclado inteiro.
    if [[ -S "/run/user/$USUARIO_UID/bus" ]] && command -v gsettings &>/dev/null; then
        como_usuario env HOME="$USUARIO_HOME" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$USUARIO_UID/bus" \
            gsettings set org.gnome.mutter.wayland xwayland-allow-grabs false 2>/dev/null || true
    fi
    pendencia "Saia da sessão e entre de novo, para valer a preferência por Wayland. Se algo não abrir, apague $arquivo"
}
