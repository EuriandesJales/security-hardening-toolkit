# shellcheck shell=bash
# shellcheck disable=SC2034  # campos lidos pelo instalador
MODULO_DESCRICAO="Proteções do kernel; no Arch, também liga o AppArmor no boot"
MODULO_PADRAO=ligado

_LSM=lsm=landlock,lockdown,yama,integrity,apparmor,bpf

_kernel_tem_apparmor() {
    local raiz="${SHT_RAIZ:-}" versao
    versao=$(uname -r)
    { zcat "$raiz/proc/config.gz" || cat "$raiz/usr/lib/modules/$versao/config" "$raiz/boot/config-$versao"; } 2>/dev/null \
        | grep -x 'CONFIG_SECURITY_APPARMOR=y' >/dev/null
}

# Só na família Arch: o AppArmor vem no kernel, mas desligado.
_ligar_apparmor_no_boot() {
    local copia
    if grep -qsE '(^| )lsm=' "${SHT_RAIZ:-}/proc/cmdline"; then
        log "O boot já define lsm=; mantido como está."
        return 0
    fi
    if ! _kernel_tem_apparmor; then
        aviso "Não confirmei suporte ao AppArmor neste kernel. O boot não foi alterado."
        return 0
    fi
    if ! grub_presente; then
        aviso "Seu carregador de boot não é o GRUB, então não mexi nele."
        aviso "Para ligar o AppArmor, instale o pacote apparmor, habilite apparmor.service e acrescente ao boot:"
        aviso "  $_LSM"
        return 0
    fi

    instalar_pacotes apparmor
    executar systemctl enable apparmor.service
    copia=$(copia_de_seguranca /etc/default/grub)
    if ! { grub_incluir_parametro /etc/default/grub "$_LSM" && grub_aplicar "$_LSM"; }; then
        restaurar_copia "$copia" /etc/default/grub
        falhar "O GRUB recusou a mudança. A configuração de boot continua como era."
    fi
    if ! simulando; then pendencia "Reinicie o computador para ligar o AppArmor."; fi
}

instalar_modulo() {
    local arquivo=/etc/sysctl.d/99-secops-hardening.conf ativos=''

    gravar_arquivo "$arquivo" <"$_RAIZ_PROJETO/arquivos/sysctl/99-secops-hardening.conf"
    if em_conteiner; then log "Em contêiner: os ajustes foram só gravados."; return 0; fi
    executar sysctl --load="${SHT_RAIZ:-}$arquivo" >/dev/null \
        || aviso "Este kernel não aceitou algum dos ajustes; os outros valem."
    feito "Proteções do kernel aplicadas."

    ativos=$(cat "${SHT_RAIZ:-}/sys/kernel/security/lsm" 2>/dev/null) || true
    if [[ ",$ativos," == *,selinux,* || ",$ativos," == *,apparmor,* ]]; then
        log "O sistema já usa SELinux ou AppArmor."
    elif [[ "$FAMILIA" == arch ]]; then
        _ligar_apparmor_no_boot
    else
        aviso "Nem SELinux nem AppArmor estão ligados. Esta família costuma trazer um deles: veja a documentação da sua distro."
    fi
}
