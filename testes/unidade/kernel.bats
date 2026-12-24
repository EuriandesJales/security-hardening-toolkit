#!/usr/bin/env bats
load ../apoio

P=lsm=landlock,lockdown,yama,integrity,apparmor,bpf

setup() {
    preparar; falso_systemctl; preparar_modulo kernel
    export FAMILIA=arch
    falso sysctl
    grub="$SHT_RAIZ/etc/default/grub"; cfg="$SHT_RAIZ/boot/grub/grub.cfg"
    mkdir -p "$SHT_RAIZ/etc/default" "$SHT_RAIZ/boot/grub" "$SHT_RAIZ/sys/kernel/security" "$SHT_RAIZ/proc"
    echo 'GRUB_CMDLINE_LINUX_DEFAULT="quiet"' >"$grub"
    echo 'cfg antigo' >"$cfg"
    echo 'capability,landlock,lockdown,yama,bpf' >"$SHT_RAIZ/sys/kernel/security/lsm"
    echo 'BOOT_IMAGE=/vmlinuz quiet' >"$SHT_RAIZ/proc/cmdline"
    echo 'CONFIG_SECURITY_APPARMOR=y' | gzip >"$SHT_RAIZ/proc/config.gz"
    # grub-mkconfig de mentira: usa a linha de verdade de /etc/default/grub
    cat >"$FALSOS/grub-mkconfig" <<'F'
#!/usr/bin/env bash
[[ -z "${MKCONFIG_FALHA:-}" ]] || exit 1
. "$SHT_RAIZ/etc/default/grub"
[[ -n "${SEM_KERNEL:-}" ]] || printf 'menuentry x {\n  linux /vmlinuz %s\n}\n' "$GRUB_CMDLINE_LINUX_DEFAULT" >"$2"
F
    chmod +x "$FALSOS/grub-mkconfig"
    falso grub-script-check
    cp "$grub" "$BATS_TEST_TMPDIR/grub.antes"
}

boot_intacto() {
    cmp "$BATS_TEST_TMPDIR/grub.antes" "$grub"
    [ "$(cat "$cfg")" = 'cfg antigo' ]
    [ "$(ls "$SHT_RAIZ/boot/grub")" = grub.cfg ]
}

@test "incluir parâmetro em cada forma da linha do GRUB" {
    source "$REPO/lib/saida.sh"; source "$REPO/lib/acoes.sh"; source "$REPO/lib/grub.sh"
    V=GRUB_CMDLINE_LINUX_DEFAULT
    caso() {   # ENTRADA ESPERADO
        printf '%s\n' "$1" >"$grub"
        grub_incluir_parametro /etc/default/grub "$P"
        echo "entrada: $1"; cat "$grub"
        [ "$(cat "$grub")" = "$2" ]
    }
    caso "$V=\"quiet splash\""  "$V=\"quiet splash $P\""
    caso "$V='quiet'"           "$V='quiet $P'"
    caso "$V=\"\""              "$V=\"$P\""
    caso "$V=quiet"             "$V=\"quiet $P\""
    caso "$V=\"quiet\" # meu"   "$V=\"quiet $P\" # meu"
    caso "GRUB_TIMEOUT=5"       $'GRUB_TIMEOUT=5\n'"$V=\"$P\""
    caso "#$V=\"x\""            "#$V=\"x\""$'\n'"$V=\"$P\""
    caso "$V=\"a\""$'\n'"$V=\"b\""  "$V=\"a\""$'\n'"$V=\"b $P\""
}

@test "os ajustes do kernel são gravados e aplicados em toda família" {
    for FAMILIA in debian fedora opensuse arch; do
        : >"$CHAMADAS"; rm -rf "$SHT_RAIZ/etc/sysctl.d"
        rodar
        [ "$status" -eq 0 ]
        grep -q '^kernel.kptr_restrict = 2' "$SHT_RAIZ/etc/sysctl.d/99-secops-hardening.conf"
        grep -q '^sysctl --load=.*/etc/sysctl.d/99-secops-hardening.conf' "$CHAMADAS"
    done
}

@test "Arch com GRUB: liga o AppArmor e pede para reiniciar" {
    rodar
    [ "$status" -eq 0 ]
    grep -q "linux /vmlinuz quiet $P" "$cfg"
    grep -q 'systemctl enable apparmor.service' "$CHAMADAS"
    grep -q Reinicie "$SHT_PENDENCIAS"
}

@test "aplicar duas vezes não repete o parâmetro" {
    rodar; rodar
    [ "$(grep -o 'lsm=' "$grub" | wc -l)" -eq 1 ]
}

@test "fora da família Arch o boot nunca é tocado" {
    for FAMILIA in debian fedora opensuse; do rodar; [ "$status" -eq 0 ]; boot_intacto; done
}

@test "pula o boot se já houver lsm=, AppArmor ou SELinux" {
    echo "quiet lsm=yama" >"$SHT_RAIZ/proc/cmdline"; rodar; [ "$status" -eq 0 ]; boot_intacto
    echo "quiet" >"$SHT_RAIZ/proc/cmdline"
    for ativo in apparmor selinux; do
        echo "capability,$ativo" >"$SHT_RAIZ/sys/kernel/security/lsm"
        rodar; [ "$status" -eq 0 ]; boot_intacto
    done
    [ -e "$SHT_RAIZ/etc/sysctl.d/99-secops-hardening.conf" ]
}

@test "sem GRUB mostra o parâmetro para fazer à mão" {
    rm "$cfg"
    rodar
    [ "$status" -eq 0 ]
    [[ "$output" == *"$P"* ]]
    cmp "$BATS_TEST_TMPDIR/grub.antes" "$grub"
}

@test "kernel sem suporte ao AppArmor: não mexe no boot" {
    echo '# CONFIG_SECURITY_APPARMOR is not set' | gzip >"$SHT_RAIZ/proc/config.gz"
    rodar
    [ "$status" -eq 0 ]; boot_intacto
}

@test "grub.cfg novo inválido: os dois arquivos ficam como eram" {
    falso grub-script-check 1
    rodar
    [ "$status" -eq 1 ]; [[ "$output" == *GRUB* ]]; boot_intacto
}

@test "grub-mkconfig falhou ou saiu sem kernel: tudo como era" {
    MKCONFIG_FALHA=1 rodar; [ "$status" -eq 1 ]; [[ "$output" == *GRUB* ]]; boot_intacto
    SEM_KERNEL=1 rodar;     [ "$status" -eq 1 ]; [[ "$output" == *GRUB* ]]; boot_intacto
}

@test "outras famílias avisam se não houver SELinux nem AppArmor" {
    FAMILIA=debian rodar
    [[ "$output" == *"[aviso]"*AppArmor* ]]
    echo 'capability,apparmor' >"$SHT_RAIZ/sys/kernel/security/lsm"
    FAMILIA=debian rodar
    [[ "$output" != *"[aviso]"* ]]
}

@test "em contêiner só grava, sem aplicar nem mexer no boot" {
    mkdir -p "$SHT_RAIZ/run"; touch "$SHT_RAIZ/run/.containerenv"
    rodar
    [ "$status" -eq 0 ]; boot_intacto
    run ! grep -q '^sysctl' "$CHAMADAS"
}

@test "simulação não altera nada" {
    SHT_SIMULAR=1 rodar
    [ "$status" -eq 0 ]; boot_intacto
    [ ! -e "$SHT_RAIZ/etc/sysctl.d" ]
}

@test "grub.cfg com muitos kernels é aceito" {
    cat >"$FALSOS/grub-mkconfig" <<'F'
#!/usr/bin/env bash
. "$SHT_RAIZ/etc/default/grub"
for i in $(seq 5000); do echo "linux /vmlinuz-$i $GRUB_CMDLINE_LINUX_DEFAULT"; done >"$2"
F
    rodar
    [ "$status" -eq 0 ]
}
