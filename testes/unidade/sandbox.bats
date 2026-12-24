#!/usr/bin/env bats
load ../apoio

setup() {
    preparar; falso_systemctl; preparar_modulo sandbox
    falso usermod
    falso firejail; falso id 0 'teste video'
    # flatpak de mentira: INSTALADO=1 faz "flatpak info" achar o Flatseal
    cat >"$FALSOS/flatpak" <<'F'
#!/usr/bin/env bash
if [[ "$1" == info ]]; then [[ -n "${INSTALADO:-}" ]]; exit; fi
echo "flatpak $*" >>"$CHAMADAS"; exit "${FLATPAK_RC:-0}"
F
    # runuser de mentira: roda o comando como o próprio usuário do teste
    printf '#!/usr/bin/env bash\nshift 3; exec "$@"\n' >"$FALSOS/runuser"
    chmod +x "$FALSOS/flatpak" "$FALSOS/runuser"
    falso stat 0 '4755 root'
    mkdir -p "$USUARIO_HOME"; : >"$USUARIO_HOME/.bashrc"
    com_janelas
}

@test "sem interface gráfica: nada de Flatpak nem Flatseal" {
    rm -r "$SHT_RAIZ/usr/share/wayland-sessions"
    rodar
    [ "$status" -eq 0 ]
    run ! grep -qi flatpak "$CHAMADAS"
}

@test "Firejail restrito a um grupo: a pessoa entra nele" {
    falso stat 0 '4750 firejail'
    rodar
    [ "$status" -eq 0 ]
    grep -qx 'usermod -aG firejail teste' "$CHAMADAS"
    grep -q 'entre de novo' "$SHT_PENDENCIAS"
}

@test "quem já está no grupo não é incluído de novo" {
    falso stat 0 '4750 firejail'; falso id 0 'teste firejail'
    rodar
    run ! grep -q usermod "$CHAMADAS"
}

@test "Firejail liberado para todos: nenhum grupo muda" {
    rodar
    [ "$status" -eq 0 ]
    run ! grep -q usermod "$CHAMADAS"
}

@test "firejail.users existente mantém os outros e ganha a pessoa uma vez" {
    mkdir -p "$SHT_RAIZ/etc/firejail"; printf 'maria' >"$SHT_RAIZ/etc/firejail/firejail.users"
    rodar; rodar
    [ "$(cat "$SHT_RAIZ/etc/firejail/firejail.users")" = $'maria\nteste' ]
}

@test "firejail.users ausente não é criado" {
    rodar
    [ ! -e "$SHT_RAIZ/etc/firejail/firejail.users" ]
}

@test "instala o perfil e o sandbox-run executável" {
    rodar
    grep -q '^x11 none' "$SHT_RAIZ/etc/firejail/secops-untrusted.profile"
    [ -x "$SHT_RAIZ/usr/local/bin/sandbox-run" ]
}

@test "atalhos entram uma vez, só nos shells que a pessoa usa" {
    rodar; rodar
    [ "$(grep -c '>>> secops-sandbox >>>' "$USUARIO_HOME/.bashrc")" -eq 1 ]
    [ ! -e "$USUARIO_HOME/.zshrc" ]
    run bash -c ". '$USUARIO_HOME/.config/secops/sandbox.sh'; alias jail jail-net jail-shell"
    [ "$status" -eq 0 ]
}

@test "Flatseal: instala do Flathub, não repete, e a falha é só aviso" {
    rodar
    grep -q 'flatpak install .*flathub com.github.tchx84.Flatseal' "$CHAMADAS"
    : >"$CHAMADAS"
    INSTALADO=1 rodar
    run ! grep -q 'flatpak install' "$CHAMADAS"
    FLATPAK_RC=1 rodar
    [ "$status" -eq 0 ]
    [[ "$output" == *"[aviso]"*Flatseal* ]]
}

@test "sandbox-run sem Wayland avisa e ainda roda, sem rede" {
    WAYLAND_DISPLAY='' run "$REPO/arquivos/bin/sandbox-run" true
    [ "$status" -eq 0 ]
    [[ "$output" == *"programas com janela"* ]]
    grep -q -- '--net=none' "$CHAMADAS"
}

@test "sandbox-run explica quando a pessoa não pode usar o Firejail" {
    chmod -x "$FALSOS/firejail"
    run env PATH="$FALSOS:/usr/bin:/bin" WAYLAND_DISPLAY='' "$REPO/arquivos/bin/sandbox-run" true
    [ "$status" -ne 0 ]
    [[ "$output" == *"entre de novo"* ]]
}

@test "simulação não altera nada" {
    SHT_SIMULAR=1 rodar
    [ "$status" -eq 0 ]
    [ ! -e "$SHT_RAIZ/usr/local" ]
    [ ! -s "$USUARIO_HOME/.bashrc" ]
}
